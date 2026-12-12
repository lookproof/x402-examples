"""Domain monitor: check a list of domains with Lookproof's domain health check (x402, USDC on Base)
and alert when SPF, DKIM, DMARC or MTA-STS changes or gets weaker.

Dry run by default: shows the domains, the price per check and the cost per run, then stops.
Pass --pay (or X402_PAY=1) to check; that spends real USDC on Base mainnet. Every payment goes only to
Lookproof's own address, at most the advertised $0.08, and never twice for one check (x402_guard.py,
which ships next to this file). Only one run at a time: a second run refuses to start. Made for cron: one run checks every domain once, keeps the
latest result per domain in a state file and alerts only on a difference from the previous run.

Usage:
    python monitor.py [domain ...] [--pay] [--test-alert]

Domains come from the arguments, else DOMAINS (comma-separated), else DOMAINS_FILE (one per line).
Responses from the API are data: they are compared and quoted in alerts, never followed.
"""
import asyncio
import hashlib
import json
import os
import re
import smtplib
import ssl
import sys
import tempfile
import time
from contextlib import contextmanager
from email.message import EmailMessage
from pathlib import Path

import httpx
from eth_account import Account
from x402.http import decode_payment_required_header, decode_payment_response_header
from x402.http.clients import x402HttpxClient
from x402.mechanisms.evm import EthAccountSigner
from x402.schemas.errors import NoMatchingRequirementsError

from x402_guard import AlreadyPaid, PaymentBlocked, PendingPayments, allowlist_from_env, guarded_client, refusal

try:
    import fcntl  # POSIX: one run at a time
except ImportError:  # Windows: no run lock; the payment journal still prevents double payment
    fcntl = None

HERE = Path(__file__).resolve().parent
API = os.getenv("LOOKPROOF_API_URL", "https://api.lookproof.dev").rstrip("/")
PATH = "/v1/domain/health"
PRICE = 80000  # the advertised price of /v1/domain/health in USDC atomic units ($0.08): never pay more
MAX_SPEND = float(os.getenv("MAX_SPEND_USD") or "0.10")  # budget per run
PAY = "--pay" in sys.argv or os.getenv("X402_PAY") == "1"
STATE_FILE = Path(os.path.expanduser(os.getenv("STATE_FILE") or HERE / ".monitor-state.json"))
PENDING = os.getenv("X402_PENDING_FILE") or str(HERE / ".x402-pending.json")
ALERT_ON = (os.getenv("ALERT_ON") or "change").strip().lower()  # change | weaker
DELIVERY = [d.strip().lower() for d in (os.getenv("DELIVERY") or "stdout").split(",") if d.strip()]
MAX_DOMAINS = 50
PAUSE_S = 1.0  # stay well inside the API's 60 requests/minute per IP

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")


def stop(msg: str) -> None:
    print(msg, file=sys.stderr)
    sys.exit(1)


# --- Input ------------------------------------------------------------------

def load_domains(argv: list[str]) -> list[str]:
    raw = [a for a in argv if not a.startswith("--")]
    if not raw and os.getenv("DOMAINS"):
        raw = os.environ["DOMAINS"].split(",")
    if not raw and os.getenv("DOMAINS_FILE"):
        lines = Path(os.path.expanduser(os.environ["DOMAINS_FILE"])).read_text().splitlines()
        raw = [ln.split("#", 1)[0] for ln in lines]
    domains = []
    for d in (x.strip().lower().rstrip(".") for x in raw):
        if not d:
            continue
        if not DOMAIN_RE.match(d):
            stop(f"Not a domain name: {d!r}")
        if d not in domains:
            domains.append(d)
    if not domains:
        stop("No domains. Pass them as arguments, or set DOMAINS or DOMAINS_FILE.")
    if len(domains) > MAX_DOMAINS:
        stop(f"{len(domains)} domains; this example checks at most {MAX_DOMAINS} per run.")
    return domains


def load_private_key() -> str:
    """PRIVATE_KEY from the environment, or PRIVATE_KEY_FILE (a file only you can read)."""
    key, path = os.getenv("PRIVATE_KEY"), os.getenv("PRIVATE_KEY_FILE")
    if key and path:
        stop("Set PRIVATE_KEY or PRIVATE_KEY_FILE, not both.")
    if path:
        p = Path(path).expanduser()
        if os.name == "posix" and p.stat().st_mode & 0o077:
            stop(f"{p} is readable by other users. Run: chmod 600 {p}")
        key = p.read_text().strip()
    if not key:
        stop("Set PRIVATE_KEY or PRIVATE_KEY_FILE (a dedicated wallet with a few dollars of USDC on Base).")
    return key


def payto_allowlist() -> frozenset[str]:
    """Lookproof's own address, unless PAYTO_ALLOWLIST replaces it (set but empty: pay no one)."""
    try:
        return allowlist_from_env(os.getenv("PAYTO_ALLOWLIST"))
    except ValueError as e:
        stop(str(e))


@contextmanager
def run_lock():
    """Only one paying run at a time: overlapping cron runs would each pay for the same domains."""
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(str(STATE_FILE) + ".lock", "a") as lock:
        if fcntl:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                stop(f"Not paid: another monitor run is in progress (lock {lock.name}). Nothing was checked.")
        try:
            yield
        finally:
            if fcntl:
                fcntl.flock(lock, fcntl.LOCK_UN)


# --- Posture: the parts of a result that are compared between runs ----------

SPF_ALL = {"-": (3, "-all (fail)"), "~": (2, "~all (softfail)"), "?": (1, "?all (neutral)"),
           "+": (0, "+all (anyone may send)")}
SPF_BROKEN = {"SPF_TOO_MANY_LOOKUPS", "SPF_SYNTAX_ERROR", "SPF_MULTIPLE_RECORDS", "SPF_INCLUDE_LOOP"}
DMARC_RANK = {"none": 1, "quarantine": 2, "reject": 3}
STS_RANK = {"none": 1, "testing": 2, "enforce": 3}


def digest(text: str | None) -> str | None:
    return hashlib.sha256(text.encode()).hexdigest()[:16] if text else None


def spf_posture(spf: dict, codes: set[str]) -> dict:
    record = spf.get("record")
    if not record:
        return {"strength": 0, "label": "no SPF record", "record": None}
    strength, label = SPF_ALL.get(spf.get("all_qualifier"), (1, "no all mechanism"))
    broken = sorted(codes & SPF_BROKEN)
    if broken:
        strength, label = 0, f"{label}, but invalid ({', '.join(broken)})"
    return {"strength": strength, "label": label, "record": record}


def dmarc_posture(dmarc: dict) -> dict:
    if not dmarc.get("record"):
        return {"strength": [0, 0, 0], "label": "no DMARC record", "record": None}
    policy = dmarc.get("applied_policy") or dmarc.get("policy")
    pct = dmarc.get("pct") if dmarc.get("pct") is not None else 100
    test = bool(dmarc.get("test_mode"))
    label = f"p={policy}" + (f" pct={pct}" if pct != 100 else "") + (" (test mode)" if test else "")
    # Compared in order: policy, then pct, then not-in-test-mode.
    return {"strength": [DMARC_RANK.get(policy, 0), pct, 0 if test else 1], "label": label,
            "record": dmarc.get("record"), "subdomain_policy": dmarc.get("subdomain_policy")}


def dkim_posture(dkim: dict) -> dict:
    keys = {}
    for k in dkim.get("found", []):
        keys[k.get("selector")] = {"bits": k.get("key_bits"), "type": k.get("key_type"),
                                   "revoked": bool(k.get("revoked")), "testing": bool(k.get("testing")),
                                   "key": digest(k.get("record"))}
    if not keys:
        label = "no DKIM key found on the common selectors"
    else:
        # A revoked key (empty p=) has no type or size (lookproof/lookproof#357: "rsa None bit").
        label = ", ".join(f"{s} (revoked)" if v["revoked"] else f"{s} ({v['type']} {v['bits']} bit)"
                          for s, v in sorted(keys.items()))
    return {"label": label, "selectors": keys}


def mta_sts_posture(sts: dict) -> dict:
    if not sts.get("record"):
        return {"strength": 0, "label": "no MTA-STS record"}
    policy = sts.get("policy") or {}
    if not sts.get("policy_fetched"):
        return {"strength": 0, "label": "MTA-STS record, but the policy could not be fetched",
                "policy_id": sts.get("policy_id")}
    mode = policy.get("mode")
    uncovered = sorted(sts.get("uncovered_mx") or [])
    label = f"mode={mode} max_age={policy.get('max_age')}" + (f", MX not covered: {', '.join(uncovered)}"
                                                              if uncovered else "")
    return {"strength": STS_RANK.get(mode, 0), "label": label, "policy_id": sts.get("policy_id"),
            "mx": sorted(policy.get("mx") or []), "uncovered_mx": uncovered}


def posture(result: dict) -> dict:
    """Extract the compared fields. A section that failed is None (unknown, not 'missing')."""
    data = result.get("data") or {}
    codes = {f.get("code") for f in result.get("findings", []) if isinstance(f, dict)}
    out = {}
    for name, fn in (("spf", lambda s: spf_posture(s, codes)), ("dkim", dkim_posture),
                     ("dmarc", dmarc_posture), ("mta_sts", mta_sts_posture)):
        section = data.get(name)
        out[name] = fn(section) if isinstance(section, dict) else None
    return out


def weaker_dkim(old: dict, new: dict) -> list[str]:
    why = []
    for sel, o in old["selectors"].items():
        n = new["selectors"].get(sel)
        if n is None:
            why.append(f"selector {sel} disappeared")
        elif n["revoked"] and not o["revoked"]:
            why.append(f"selector {sel} was revoked")
        elif (n["bits"] or 0) < (o["bits"] or 0):
            why.append(f"selector {sel} key shrank from {o['bits']} to {n['bits']} bit")
        elif n["testing"] and not o["testing"]:
            why.append(f"selector {sel} switched to testing mode")
    return why


def compare(domain: str, old: dict | None, new: dict) -> list[dict]:
    """Events between two postures: weaker, changed or unknown (check failed this run)."""
    events = []
    for check in ("spf", "dkim", "dmarc", "mta_sts"):
        o, n = (old or {}).get(check), new.get(check)
        if n is None:
            events.append({"domain": domain, "check": check, "kind": "unknown",
                           "before": o["label"] if o else None, "after": "check failed this run"})
            continue
        if o is None or o == n:
            continue
        if check == "dkim":
            reasons = weaker_dkim(o, n)
            kind = "weaker" if reasons else "changed"
        else:
            reasons = []
            kind = "weaker" if n["strength"] < o["strength"] else "changed"
            if check == "mta_sts" and len(n.get("uncovered_mx", [])) > len(o.get("uncovered_mx", [])):
                kind = "weaker"
        before, after = o["label"], n["label"]
        if before == after:  # same summary: show what differs underneath
            before, after = detail(check, o), detail(check, n)
        events.append({"domain": domain, "check": check, "kind": kind, "before": before,
                       "after": after + (f" ({'; '.join(reasons)})" if reasons else "")})
    return events


def detail(check: str, p: dict) -> str:
    if check in ("spf", "dmarc"):
        return p.get("record") or p["label"]
    if check == "dkim":
        return ", ".join(f"{s} key {v['key']}" for s, v in sorted(p["selectors"].items())) or p["label"]
    return f"{p['label']}, policy id {p.get('policy_id')}, mx {', '.join(p.get('mx') or []) or '-'}"


# --- State ------------------------------------------------------------------

def load_state() -> dict:
    try:
        return json.loads(STATE_FILE.read_text())
    except FileNotFoundError:
        return {"domains": {}}


def save_state(state: dict) -> None:
    """Write atomically (temp file + rename), readable only by you."""
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=STATE_FILE.parent, prefix=".monitor-state.")
    with os.fdopen(fd, "w") as f:
        json.dump(state, f, indent=1, sort_keys=True)
    os.chmod(tmp, 0o600)
    os.replace(tmp, STATE_FILE)


# --- Alerts -----------------------------------------------------------------

CHECK_NAMES = {"spf": "SPF", "dkim": "DKIM", "dmarc": "DMARC", "mta_sts": "MTA-STS"}


def clean(text, limit: int = 160) -> str:
    """Quote API data safely: printable characters only, no mentions, bounded length."""
    s = "".join(c if c.isprintable() else " " for c in str(text))
    s = s.replace("@", "@​").replace("`", "'")
    return s if len(s) <= limit else s[: limit - 3] + "..."


def format_events(events: list[dict]) -> str:
    lines = []
    for e in events:
        tag = {"weaker": "WEAKER", "changed": "CHANGED", "unknown": "UNKNOWN"}[e["kind"]]
        lines.append(f"[{tag}] {e['domain']} {CHECK_NAMES[e['check']]}: "
                     f"{clean(e['before'])} -> {clean(e['after'])}")
    return "\n".join(lines)


def send_discord(subject: str, text: str) -> None:
    url = os.environ["DISCORD_WEBHOOK_URL"]
    body = {"content": f"{subject}\n{text}"[:1990], "allowed_mentions": {"parse": []}}
    r = httpx.post(url, json=body, timeout=30)
    if r.is_error:  # never print the URL: it is the webhook secret
        raise RuntimeError(f"Discord answered HTTP {r.status_code}")


def send_telegram(subject: str, text: str) -> None:
    url = f"https://api.telegram.org/bot{os.environ['TELEGRAM_BOT_TOKEN']}/sendMessage"
    try:
        r = httpx.post(url, json={"chat_id": os.environ["TELEGRAM_CHAT_ID"], "text": f"{subject}\n{text}"[:4000],
                                  "disable_web_page_preview": True}, timeout=30)
    except httpx.HTTPError as e:  # the URL contains the bot token: report the type only
        raise RuntimeError(f"Telegram request failed: {type(e).__name__}") from None
    if r.is_error:
        raise RuntimeError(f"Telegram answered HTTP {r.status_code}")


def send_email(subject: str, text: str) -> None:
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = subject, os.environ["MAIL_FROM"], os.environ["MAIL_TO"]
    msg.set_content(text + "\n")
    host, port = os.environ["SMTP_HOST"], int(os.getenv("SMTP_PORT") or "587")
    ctx = ssl.create_default_context()
    smtp = smtplib.SMTP_SSL(host, port, context=ctx, timeout=30) if port == 465 else smtplib.SMTP(host, port, timeout=30)
    with smtp:
        if port != 465:
            smtp.starttls(context=ctx)
        if os.getenv("SMTP_USER"):
            smtp.login(os.environ["SMTP_USER"], os.environ["SMTP_PASSWORD"])
        smtp.send_message(msg)


SENDERS = {"discord": send_discord, "telegram": send_telegram, "email": send_email}


def deliver(subject: str, text: str) -> bool:
    ok = True
    for channel in DELIVERY:
        if channel == "stdout":
            print(f"{subject}\n{text}")
            continue
        try:
            SENDERS[channel](subject, text)
        except KeyError as e:
            ok = False
            print(f"Alert via {channel} not sent: missing setting {e}", file=sys.stderr)
        except Exception as e:
            ok = False
            print(f"Alert via {channel} not sent: {clean(e)}", file=sys.stderr)
    return ok


# --- Paying ---------------------------------------------------------------

class Refused(Exception):
    """The 402 offers nothing this monitor would sign."""


async def quote(http: httpx.AsyncClient, domain: str, allowlist: frozenset[str]):
    r = await http.get(API + PATH, params={"domain": domain})
    if r.status_code != 402 or "PAYMENT-REQUIRED" not in r.headers:
        raise RuntimeError(f"expected 402, got HTTP {r.status_code}")
    accepts = decode_payment_required_header(r.headers["PAYMENT-REQUIRED"]).accepts
    reasons = [refusal(req, PRICE, allowlist) for req in accepts]
    if None not in reasons:
        raise Refused(reasons[0] if reasons else "the 402 offers no payment option")
    return accepts[reasons.index(None)]


class UnknownOutcome(Exception):
    """A payment was signed, and it is not known whether it settled."""


class PaidUnreadable(Exception):
    """The payment settled, but the result could not be read."""


async def pay_and_check(domain: str, q, signer, pending: PendingPayments, allowlist: frozenset[str]) -> tuple[dict, str]:
    """Pay exactly the quote (amount, asset, network, payTo locked, at most PRICE), journaled, and return the
    result and tx hash. Raises PaymentBlocked (nothing signed), UnknownOutcome or another error (nothing paid)."""
    entry, notes = pending.begin(f"GET {PATH}?domain={domain}")
    for note in notes:
        print(note, file=sys.stderr)
    r, settled = None, False
    try:
        async with x402HttpxClient(guarded_client(signer, PRICE, pending, entry, quote=q, allowlist=allowlist),
                                   timeout=60) as http:
            r = await http.get(API + PATH, params={"domain": domain})
        receipt = r.headers.get("PAYMENT-RESPONSE")
        settled = r.status_code == 200 and bool(receipt) and decode_payment_response_header(receipt).success
        result = r.json() if settled else None
    except Exception as e:
        if pending.finish(entry, settled):
            raise UnknownOutcome(f"{type(e).__name__}: {e}") from None
        if settled:  # paid, but the body could not be read
            raise PaidUnreadable(f"paid (tx {decode_payment_response_header(receipt).transaction}), "
                                 f"but the result could not be read: {type(e).__name__}") from None
        if isinstance(e, NoMatchingRequirementsError) or isinstance(e.__cause__, NoMatchingRequirementsError):
            raise RuntimeError("not paid, payment terms changed since the quote") from None
        raise
    if pending.finish(entry, settled):
        raise UnknownOutcome(f"HTTP {r.status_code}")
    if not settled:
        raise RuntimeError(f"not paid, HTTP {r.status_code}")
    return result, decode_payment_response_header(receipt).transaction


async def run(domains: list[str]) -> int:
    allow = payto_allowlist()
    quotes = []
    async with httpx.AsyncClient(timeout=30) as http:
        for domain in domains:  # every domain's price, so the total and the cap check are exact
            try:
                quotes.append(await quote(http, domain, allow))
            except Refused as e:
                stop(f"Not paying for {domain}: {e}.")
    prices = [int(q.amount) / 1e6 for q in quotes]
    total = sum(prices)
    each = f" x ${prices[0]:.3f}" if len(set(prices)) == 1 else ""
    first = quotes[0]
    print(f"{len(domains)} domains{each} = ${total:.3f} per run "
          f"(${total * 30:.2f} per 30 days if run daily). USDC on {first.network}, payTo {first.pay_to}")
    if not PAY:
        print("Dry run: nothing paid. Re-run with --pay (or X402_PAY=1) to check the domains "
              "(real USDC on Base mainnet).")
        return 0
    if total > MAX_SPEND + 1e-9:
        stop(f"This run would cost ${total:.3f}, more than MAX_SPEND_USD={MAX_SPEND:g}. "
             f"Raise MAX_SPEND_USD to at least {total:.2f} or check fewer domains.")
    signer = EthAccountSigner(Account.from_key(load_private_key()))
    with run_lock():
        return await paid_run(domains, signer, allow)


async def paid_run(domains: list[str], signer, allow: frozenset[str]) -> int:
    pending = PendingPayments(PENDING)
    state = load_state()
    events, failures, spent, txs, compared = [], [], 0.0, [], 0
    for i, domain in enumerate(domains):
        if i:
            time.sleep(PAUSE_S)
        try:
            async with httpx.AsyncClient(timeout=30) as http:
                q = await quote(http, domain, allow)
        except Exception as e:
            failures.append(f"{domain}: not checked, {clean(e)}")
            continue
        p = int(q.amount) / 1e6
        if spent + p > MAX_SPEND + 1e-9:
            failures.append(f"{domain}: not checked, would exceed MAX_SPEND_USD")
            continue
        spent += p  # counted before paying: a failure after signing may still have been paid
        try:
            result, tx = await pay_and_check(domain, q, signer, pending, allow)
        except AlreadyPaid as e:  # an earlier run paid for this domain, and its result was lost
            failures.append(f"{domain}: not checked, {e}")
            spent -= p
            continue
        except PaymentBlocked as e:  # an earlier payment is unresolved: stop, nothing new is signed
            spent -= p
            failures.append(f"Not paid: {e}. The remaining {len(domains) - i} domain(s) were not checked.")
            break
        except UnknownOutcome as e:
            failures.append(f"{domain}: possibly paid ${p:.3f}, no result ({clean(e)}). The outcome is unknown, so "
                            f"this run stops and no new payment is signed until it is reconciled (automatically, "
                            f"once the authorization has expired). Journal: {pending.path}")
            break
        except PaidUnreadable as e:  # paid: stays counted
            failures.append(f"{domain}: {clean(e)}")
            continue
        except Exception as e:  # nothing was signed
            spent -= p
            failures.append(f"{domain}: {clean(e)}")
            continue
        txs.append(tx)
        new = posture(result)
        prev = state["domains"].get(domain)
        if prev is None:
            print(f"{domain}: baseline recorded")
            for check, v in new.items():
                print(f"  {CHECK_NAMES[check]:<8} {clean(v['label']) if v else 'check failed'}")
        compared += prev is not None
        domain_events = compare(domain, prev and prev["posture"], new)
        events += domain_events
        # Keep the last known value of a section that failed this run.
        merged = {k: (v if v is not None else (prev or {}).get("posture", {}).get(k)) for k, v in new.items()}
        state["domains"][domain] = {"posture": merged, "checked_at": result.get("checked_at"),
                                    "status": result.get("status"), "request_id": result.get("request_id")}
    state["last_run"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    save_state(state)

    alert = [e for e in events if e["kind"] in ("weaker", "unknown")] if ALERT_ON == "weaker" else events
    ok = True
    if alert:
        n = {k: sum(e["kind"] == k for e in alert) for k in ("weaker", "changed", "unknown")}
        subject = f"Lookproof monitor: {n['weaker']} weaker, {n['changed']} changed, {n['unknown']} not checked"
        ok = deliver(subject, format_events(alert))
    elif compared:
        print(f"No changes since the previous run ({compared} domain(s) compared).")
    for f in failures:
        print(f, file=sys.stderr)
    print(f"This run cost ${spent:.3f} ({len(txs)} payments" + (f", last tx https://basescan.org/tx/{txs[-1]})"
                                                                 if txs else ")"))
    return 0 if ok and not failures else 1


def main() -> None:
    if "--test-alert" in sys.argv:  # free: no API call, just the delivery channels
        sys.exit(0 if deliver("Lookproof monitor: test alert",
                              "[WEAKER] example.com DMARC: p=reject -> p=none (test message)") else 1)
    sys.exit(asyncio.run(run(load_domains(sys.argv[1:]))))


if __name__ == "__main__":
    main()
