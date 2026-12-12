"""Payment safety of every example against the local fake API (tests/fake_lookproof.py). No real money:
the fake settles nothing on a chain, and its /rpc stands in for Base when payments are reconciled.

What must hold for the quickstart (Python and TypeScript), the README snippets, the domain monitor and
the MCP server:
- Never pay more than the advertised price of the endpoint that is called.
- Pay only an address on the payTo allowlist (Lookproof's own by default); an empty allowlist pays no one.
- Only exact USDC on Base, and only paymentFlow "authorization" (never "upfront", which settles first).
- Only assetTransferMethod "eip3009" (the kind the journal records) and maxTimeoutSeconds within 1..300.
- A paid request is never redirected: the payment signature goes only to the URL that quoted the price.
- A payment with an unknown outcome (timeout, lost response, crash) blocks every new payment until it
  is reconciled, and a retry of the same call never pays twice.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import anyio
import pytest
from eth_account import Account

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fake_lookproof  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
GUARD_COPIES = [ROOT / "quickstart/python/x402_guard.py", ROOT / "domain-monitor/x402_guard.py",
                ROOT / "mcp-server/src/lookproof_mcp/x402_guard.py"]
ENDPOINTS = {e["id"]: e for e in json.loads((ROOT / "docs/endpoints.json").read_text())}
PAY_TO = fake_lookproof.LOOKPROOF_PAY_TO
OTHER_PAY_TO = "0x000000000000000000000000000000000000dEaD"
HEALTH_PRICE = 80000  # $0.08, the advertised price of /v1/domain/health
TS_DIR = ROOT / "quickstart/typescript"
HAVE_TS = shutil.which("node") is not None and (TS_DIR / "node_modules/@x402/fetch").is_dir()
ENV_KEYS = ["X402_PAY", "PRIVATE_KEY", "PRIVATE_KEY_FILE", "MAX_SPEND_USD", "PAYTO_ALLOWLIST", "LOOKPROOF_API_URL",
            "LOOKPROOF_API_KEY", "BASE_RPC_URL", "X402_PENDING_FILE", "DOMAINS", "DOMAINS_FILE", "STATE_FILE",
            "ALERT_ON", "DELIVERY"]


@pytest.fixture()
def api(monkeypatch, tmp_path):
    for k in [k for k in os.environ if k.startswith("FAKE_")] + ENV_KEYS:
        monkeypatch.delenv(k, raising=False)
    fake_lookproof.reset()
    server = fake_lookproof.serve(0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}"
    monkeypatch.setenv("LOOKPROOF_API_URL", url)
    monkeypatch.setenv("BASE_RPC_URL", url + "/rpc")
    monkeypatch.setenv("X402_PENDING_FILE", str(tmp_path / "pending.json"))
    yield SimpleNamespace(url=url, pending=tmp_path / "pending.json", tmp=tmp_path)
    server.shutdown()


@pytest.fixture()
def key():
    return Account.create().key.hex()  # throwaway; the fake never settles anything on a chain


def signed():
    return [r for r in fake_lookproof.requests_log if r["signed"]]


def expire_pending(path: Path) -> None:
    """Pretend the pending authorizations' validBefore has passed (instead of waiting minutes)."""
    state = json.loads(path.read_text())
    for e in state["entries"]:
        if e.get("nonce"):
            e["valid_before"] = int(time.time()) - 120
    path.write_text(json.dumps(state))


# Every request that is not to the local fake goes to a dead proxy, so a script that ignored
# LOOKPROOF_API_URL or BASE_RPC_URL fails instead of reaching the live API or Base.
OFFLINE = {"HTTPS_PROXY": "http://127.0.0.1:9", "HTTP_PROXY": "http://127.0.0.1:9", "NO_PROXY": "127.0.0.1",
           "NODE_USE_ENV_PROXY": "1"}


def run(cmd: list[str], cwd: Path, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=120,
                          env={**os.environ, "PYTHONUNBUFFERED": "1", **OFFLINE, **(env or {})})


# --- The guard module ---------------------------------------------------------

def test_guard_copies_are_identical():
    # Each example folder can be copied on its own, so each carries the same guard file.
    texts = {p.read_text() for p in GUARD_COPIES}
    assert len(texts) == 1, "the x402_guard.py copies differ; copy mcp-server/src/lookproof_mcp/x402_guard.py"


def _guard():
    sys.path.insert(0, str(ROOT / "mcp-server/src"))
    from lookproof_mcp import x402_guard
    return x402_guard


def _req(**kw):
    from x402.schemas import PaymentRequirements
    base = dict(scheme="exact", network="eip155:8453", asset="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                amount="80000", pay_to=PAY_TO, max_timeout_seconds=60, extra={"name": "USD Coin", "version": "2"})
    return PaymentRequirements(**{**base, **kw})


def test_allowlist_is_lookproofs_own_address():
    g = _guard()
    assert g.PAY_TO_ALLOWLIST == frozenset({PAY_TO.lower()}) and g.LOOKPROOF_PAY_TO == PAY_TO


@pytest.mark.parametrize("value, expected", [
    (None, frozenset({PAY_TO.lower()})),                      # unset: Lookproof's own address
    ("", frozenset()),                                         # set but empty: pay no one
    (f" {OTHER_PAY_TO}, {PAY_TO} ", frozenset({OTHER_PAY_TO.lower(), PAY_TO.lower()})),
])
def test_allowlist_from_env(value, expected):
    assert _guard().allowlist_from_env(value) == expected


def test_allowlist_from_env_rejects_non_addresses():
    with pytest.raises(ValueError, match="not an address"):
        _guard().allowlist_from_env("0x123")


@pytest.mark.parametrize("req, allowlist, reason", [
    (dict(pay_to=OTHER_PAY_TO), None, "not in the allowlist"),
    (dict(), frozenset(), "allowlist is empty"),
    (dict(amount="80001"), None, "more than the advertised"),
    (dict(network="eip155:1"), None, "only exact USDC on Base"),
    (dict(asset="0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"), None, "only exact USDC on Base"),
    (dict(scheme="upto"), None, "only exact USDC on Base"),
    (dict(extra={"name": "USD Coin", "version": "2", "paymentFlow": "upfront"}), None, "upfront"),
    (dict(extra={"name": "USD Coin", "version": "2", "paymentFlow": "escrow"}), None, "escrow"),
    (dict(extra={"name": "USD Coin", "version": "2", "assetTransferMethod": "permit2"}), None, "assetTransferMethod"),
    (dict(max_timeout_seconds=0), None, "maxTimeoutSeconds"),
    (dict(max_timeout_seconds=301), None, "maxTimeoutSeconds"),
    (dict(max_timeout_seconds=10_000_000_000), None, "maxTimeoutSeconds"),
])
def test_policy_refuses(req, allowlist, reason):
    g = _guard()
    r = _req(**req)
    why = g.refusal(r, HEALTH_PRICE) if allowlist is None else g.refusal(r, HEALTH_PRICE, allowlist)
    assert why is not None and reason in why
    policy = (g.payment_policy(HEALTH_PRICE) if allowlist is None
              else g.payment_policy(HEALTH_PRICE, allowlist=allowlist))
    assert policy(2, [r]) == []


def test_policy_accepts_the_advertised_terms_and_never_v1():
    g = _guard()
    ok = [_req(), _req(amount="40000", pay_to=PAY_TO.lower()),
          _req(extra={"name": "USD Coin", "version": "2", "paymentFlow": "authorization"}),
          _req(extra={"name": "USD Coin", "version": "2", "assetTransferMethod": "eip3009"}),
          _req(max_timeout_seconds=1), _req(max_timeout_seconds=300)]
    assert all(g.refusal(r, HEALTH_PRICE) is None for r in ok)
    assert g.payment_policy(HEALTH_PRICE)(2, ok) == ok
    assert g.payment_policy(HEALTH_PRICE)(1, ok) == [], "x402 v1 requirements are never paid"
    quote = _req()
    assert g.payment_policy(HEALTH_PRICE, quote)(2, [_req(amount="40000"), quote]) == [quote], "locked to the quote"


def test_authorization_state_selector():
    from eth_utils import keccak
    assert _guard().AUTHORIZATION_STATE == "0x" + keccak(text="authorizationState(address,bytes32)")[:4].hex()


# --- Quickstart (Python and TypeScript) ---------------------------------------

LANGS = ["python", pytest.param("typescript", marks=pytest.mark.skipif(
    not HAVE_TS, reason="needs node and `npm ci` in quickstart/typescript"))]


def quickstart(lang: str, *args: str, env: dict | None = None):
    if lang == "python":
        return run([sys.executable, "quickstart.py", *args], ROOT / "quickstart/python", env)
    return run(["node", "quickstart.ts", *args], TS_DIR, env)


@pytest.mark.parametrize("lang", LANGS)
def test_quickstart_dry_run_signs_nothing(api, key, lang):
    r = quickstart(lang, env={"PRIVATE_KEY": key})
    assert r.returncode == 0, r.stdout + r.stderr
    assert "Price: $0.080 USDC on eip155:8453" in r.stdout and "Dry run" in r.stdout
    assert signed() == [] and not api.pending.exists()


@pytest.mark.parametrize("lang", LANGS)
def test_quickstart_pays_the_advertised_price_to_lookproof(api, key, lang):
    r = quickstart(lang, "--pay", env={"PRIVATE_KEY": key})
    assert r.returncode == 0, r.stdout + r.stderr
    assert "This run cost $0.080" in r.stdout
    assert [(p["amount"], p["to"].lower()) for p in fake_lookproof.paid_log] == [("80000", PAY_TO.lower())]
    assert json.loads(api.pending.read_text())["entries"] == [], "a settled payment leaves nothing pending"


@pytest.mark.parametrize("lang", LANGS)
@pytest.mark.parametrize("knobs", [
    {"FAKE_SWITCH_PAY_TO": OTHER_PAY_TO},         # the paid 402 asks for another address
    {"FAKE_SWITCH_PRICE_FACTOR": "12.5"},         # the paid 402 asks $1, the quickstart showed $0.08
    {"FAKE_SWITCH_PRICE_FACTOR": "0.5"},          # even less: only the terms that were shown are signed
])
def test_quickstart_never_signs_other_terms_than_shown(api, key, monkeypatch, lang, knobs):
    for k, v in knobs.items():
        monkeypatch.setenv(k, v)
    r = quickstart(lang, "--pay", env={"PRIVATE_KEY": key})
    assert r.returncode != 0 and "Not paid" in r.stdout + r.stderr, r.stdout + r.stderr
    assert signed() == [] and fake_lookproof.paid_log == []


@pytest.mark.parametrize("lang", LANGS)
@pytest.mark.parametrize("knobs, env, reason", [
    ({"FAKE_PAY_TO": OTHER_PAY_TO}, {}, "not in the allowlist"),
    ({}, {"PAYTO_ALLOWLIST": OTHER_PAY_TO}, "not in the allowlist"),
    ({}, {"PAYTO_ALLOWLIST": ""}, "allowlist is empty"),
    ({"FAKE_PRICE_FACTOR": "1.25"}, {}, "more than the advertised"),   # $0.10, the old default cap
    ({"FAKE_PAYMENT_FLOW": "upfront"}, {}, "upfront"),
    ({"FAKE_ASSET_TRANSFER_METHOD": "permit2"}, {}, "assetTransferMethod"),
    ({"FAKE_MAX_TIMEOUT": "10000000000"}, {}, "maxTimeoutSeconds"),
    ({"FAKE_MAX_TIMEOUT": "0"}, {}, "maxTimeoutSeconds"),
])
def test_quickstart_refuses_before_signing(api, key, monkeypatch, lang, knobs, env, reason):
    for k, v in knobs.items():
        monkeypatch.setenv(k, v)
    r = quickstart(lang, "--pay", env={"PRIVATE_KEY": key, **env})
    assert r.returncode != 0 and reason in r.stdout + r.stderr, r.stdout + r.stderr
    assert signed() == [] and fake_lookproof.paid_log == []
    dry = quickstart(lang, env={"PRIVATE_KEY": key, **env})
    assert reason in dry.stdout + dry.stderr, "the dry run shows the refusal as well"


@pytest.mark.parametrize("lang", LANGS)
def test_quickstart_pays_the_longest_allowed_timeout(api, key, monkeypatch, lang):
    monkeypatch.setenv("FAKE_MAX_TIMEOUT", "300")  # what Lookproof's own 402s ask for
    r = quickstart(lang, "--pay", env={"PRIVATE_KEY": key})
    assert r.returncode == 0, r.stdout + r.stderr
    assert len(fake_lookproof.paid_log) == 1


@pytest.mark.parametrize("lang", LANGS)
def test_quickstart_paid_request_does_not_follow_redirects(api, key, monkeypatch, lang):
    monkeypatch.setenv("FAKE_REDIRECT_PAID", "1")  # the paid request is answered with 307 elsewhere
    r = quickstart(lang, "--pay", env={"PRIVATE_KEY": key})
    assert r.returncode != 0, r.stdout + r.stderr
    assert fake_lookproof.redirected_log == [], "the signed request must not be sent to the redirect target"
    assert fake_lookproof.paid_log == []


@pytest.mark.parametrize("lang", LANGS)
def test_quickstart_pays_an_address_the_user_allowlisted(api, key, monkeypatch, lang):
    monkeypatch.setenv("FAKE_PAY_TO", OTHER_PAY_TO)
    r = quickstart(lang, "--pay", env={"PRIVATE_KEY": key, "PAYTO_ALLOWLIST": f"{PAY_TO}, {OTHER_PAY_TO.lower()}"})
    assert r.returncode == 0, r.stdout + r.stderr
    assert [p["to"].lower() for p in fake_lookproof.paid_log] == [OTHER_PAY_TO.lower()]


@pytest.mark.parametrize("lang", LANGS)
def test_quickstart_retry_after_lost_response_never_pays_twice(api, key, monkeypatch, lang):
    monkeypatch.setenv("FAKE_SETTLE_THEN_STATUS", "504")  # paid, then the response is lost
    first = quickstart(lang, "--pay", env={"PRIVATE_KEY": key})
    assert first.returncode != 0 and "outcome is unknown" in first.stdout + first.stderr
    assert len(fake_lookproof.paid_log) == 1
    monkeypatch.delenv("FAKE_SETTLE_THEN_STATUS")

    retry = quickstart(lang, "--pay", env={"PRIVATE_KEY": key})  # while the authorization can still settle
    assert retry.returncode != 0 and "outcome is unknown" in retry.stdout + retry.stderr
    assert len(signed()) == 1, "nothing new is signed while an earlier payment is unresolved"

    other = quickstart(lang, "example.org", "--pay", env={"PRIVATE_KEY": key})  # another call is blocked too
    assert other.returncode != 0 and "outcome is unknown" in other.stdout + other.stderr
    assert len(signed()) == 1

    expire_pending(api.pending)
    reconciled = quickstart(lang, "--pay", env={"PRIVATE_KEY": key})
    out = reconciled.stdout + reconciled.stderr
    assert reconciled.returncode != 0 and "was settled" in out, out
    assert len(signed()) == 1 and len(fake_lookproof.paid_log) == 1, "the retry of a paid call does not pay again"

    again = quickstart(lang, "--pay", env={"PRIVATE_KEY": key})  # a new, deliberate run pays normally
    assert again.returncode == 0, again.stdout + again.stderr
    assert len(fake_lookproof.paid_log) == 2


@pytest.mark.parametrize("lang", LANGS)
def test_quickstart_unsettled_payment_is_released_after_expiry(api, key, monkeypatch, lang):
    monkeypatch.setenv("FAKE_STATUS", "503")  # signed, never settled
    first = quickstart(lang, "--pay", env={"PRIVATE_KEY": key})
    assert first.returncode != 0 and "outcome is unknown" in first.stdout + first.stderr
    monkeypatch.delenv("FAKE_STATUS")
    expire_pending(api.pending)
    second = quickstart(lang, "--pay", env={"PRIVATE_KEY": key})
    assert second.returncode == 0, second.stdout + second.stderr
    assert "never settled" in second.stdout + second.stderr
    assert len(signed()) == 2 and len(fake_lookproof.paid_log) == 1


@pytest.mark.parametrize("lang", LANGS)
def test_quickstart_stays_blocked_while_the_rpc_cannot_reconcile(api, key, monkeypatch, lang):
    monkeypatch.setenv("FAKE_STATUS", "503")
    quickstart(lang, "--pay", env={"PRIVATE_KEY": key})
    monkeypatch.delenv("FAKE_STATUS")
    expire_pending(api.pending)
    monkeypatch.setenv("FAKE_RPC_STATUS", "503")
    r = quickstart(lang, "--pay", env={"PRIVATE_KEY": key})
    assert r.returncode != 0 and "could not check" in r.stdout + r.stderr, r.stdout + r.stderr
    assert len(signed()) == 1


@pytest.mark.parametrize("lang", LANGS)
def test_quickstart_reuses_the_payment_identifier_when_the_api_offers_it(api, key, monkeypatch, lang):
    monkeypatch.setenv("FAKE_PAYMENT_ID", "1")
    monkeypatch.setenv("FAKE_STATUS", "503")
    quickstart(lang, "--pay", env={"PRIVATE_KEY": key})
    monkeypatch.delenv("FAKE_STATUS")
    expire_pending(api.pending)
    r = quickstart(lang, "--pay", env={"PRIVATE_KEY": key})
    assert r.returncode == 0, r.stdout + r.stderr
    ids = [s["payment_id"] for s in signed()]
    assert len(ids) == 2 and ids[0] and ids[0] == ids[1], "the retry of the same call keeps its payment id"
    assert fake_lookproof.paid_log[0]["payment_id"] == ids[0]


@pytest.mark.parametrize("lang", LANGS)
def test_no_payment_identifier_unless_the_api_declares_it(api, key, lang):
    r = quickstart(lang, "--pay", env={"PRIVATE_KEY": key})
    assert r.returncode == 0 and signed()[0]["payment_id"] is None


# --- Domain monitor -----------------------------------------------------------------

def monitor(*args, env: dict | None = None, tmp: Path):
    base = {"STATE_FILE": str(tmp / "state.json"), "DOMAINS": "example.com"}
    return run([sys.executable, "monitor.py", *args], ROOT / "domain-monitor", {**base, **(env or {})})


def test_monitor_pays_the_advertised_price_to_lookproof(api, key):
    r = monitor("--pay", env={"PRIVATE_KEY": key}, tmp=api.tmp)
    assert r.returncode == 0, r.stdout + r.stderr
    assert [(p["amount"], p["to"].lower()) for p in fake_lookproof.paid_log] == [("80000", PAY_TO.lower())]
    assert json.loads(api.pending.read_text())["entries"] == []


@pytest.mark.parametrize("knob, value", [("FAKE_SWITCH_PAY_TO", OTHER_PAY_TO), ("FAKE_PAY_TO", OTHER_PAY_TO),
                                          ("FAKE_PRICE_FACTOR", "1.25"), ("FAKE_PAYMENT_FLOW", "upfront")])
def test_monitor_refuses_other_terms(api, key, monkeypatch, knob, value):
    monkeypatch.setenv(knob, value)
    r = monitor("--pay", env={"PRIVATE_KEY": key, "MAX_SPEND_USD": "1"}, tmp=api.tmp)
    assert r.returncode != 0, r.stdout + r.stderr
    assert signed() == [] and fake_lookproof.paid_log == []


def test_monitor_shows_and_caps_the_sum_of_every_domains_price(api, key, monkeypatch):
    monkeypatch.setenv("FAKE_DOMAIN_PRICES", "example.com=40000,example.org=80000,example.net=80000")
    dry = monitor(env={"DOMAINS": "example.com,example.org,example.net"}, tmp=api.tmp)
    assert dry.returncode == 0 and "3 domains = $0.200 per run" in dry.stdout, dry.stdout + dry.stderr
    capped = monitor("--pay", env={"PRIVATE_KEY": key, "DOMAINS": "example.com,example.org,example.net",
                                   "MAX_SPEND_USD": "0.15"}, tmp=api.tmp)
    assert capped.returncode == 1 and "would cost $0.200" in capped.stderr, capped.stdout + capped.stderr
    assert signed() == [] and fake_lookproof.paid_log == []


def test_monitor_refuses_before_paying_when_any_domain_is_refused(api, key, monkeypatch):
    monkeypatch.setenv("FAKE_DOMAIN_PRICES", "example.org=160000")  # above the advertised $0.08
    r = monitor("--pay", env={"PRIVATE_KEY": key, "DOMAINS": "example.com,example.org", "MAX_SPEND_USD": "1"},
                tmp=api.tmp)
    assert r.returncode == 1 and "example.org" in r.stderr and "more than the advertised" in r.stderr, r.stderr
    assert signed() == [] and fake_lookproof.paid_log == []


def test_monitor_empty_allowlist_pays_no_one(api, key):
    r = monitor("--pay", env={"PRIVATE_KEY": key, "PAYTO_ALLOWLIST": ""}, tmp=api.tmp)
    assert r.returncode != 0 and "allowlist is empty" in r.stderr, r.stdout + r.stderr
    assert signed() == []


def test_monitor_lost_response_stops_the_run_and_blocks_the_next(api, key, monkeypatch):
    monkeypatch.setenv("FAKE_SETTLE_THEN_STATUS", "504")
    env = {"PRIVATE_KEY": key, "DOMAINS": "example.com,example.org,example.net", "MAX_SPEND_USD": "1"}
    first = monitor("--pay", env=env, tmp=api.tmp)
    out = first.stdout + first.stderr
    assert first.returncode != 0 and "outcome is unknown" in out, out
    assert len(signed()) == 1, "the run stops at the first payment with an unknown outcome"
    monkeypatch.delenv("FAKE_SETTLE_THEN_STATUS")
    second = monitor("--pay", env=env, tmp=api.tmp)
    assert second.returncode != 0 and "outcome is unknown" in second.stdout + second.stderr
    assert len(signed()) == 1 and len(fake_lookproof.paid_log) == 1
    expire_pending(api.pending)
    third = monitor("--pay", env=env, tmp=api.tmp)
    out = third.stdout + third.stderr
    assert "was settled" in out, out
    # example.com was paid already (its data was lost): this run pays only the other two
    assert [p["path"] for p in fake_lookproof.paid_log].count("/v1/domain/health") == 3


def test_monitor_overlapping_runs_pay_once(api, key, monkeypatch):
    monkeypatch.setenv("FAKE_PAID_DELAY", "2")
    env = {**os.environ, "PYTHONUNBUFFERED": "1", **OFFLINE, "PRIVATE_KEY": key, "X402_PAY": "1",
           "STATE_FILE": str(api.tmp / "state.json"), "DOMAINS": "example.com"}
    procs = [subprocess.Popen([sys.executable, "monitor.py"], cwd=ROOT / "domain-monitor", env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for _ in range(2)]
    outs = [p.communicate(timeout=120) for p in procs]
    codes = sorted(p.returncode for p in procs)
    assert codes == [0, 1], outs
    assert any("another monitor run" in err for _, err in outs), outs
    assert len(signed()) == 1 and len(fake_lookproof.paid_log) == 1


# --- MCP server ---------------------------------------------------------------------

def mcp_env(extra: dict | None = None) -> dict:
    return {**os.environ, "PYTHONPATH": str(ROOT / "mcp-server/src"), **OFFLINE, **(extra or {})}


async def _mcp(env: dict, calls: list[tuple[str, dict]], concurrent: bool = False):
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    params = StdioServerParameters(command=sys.executable, args=["-m", "lookproof_mcp"], env=mcp_env(env))
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as s:
            await s.initialize()
            results: list = [None] * len(calls)

            async def one(i, name, args):
                results[i] = json.loads((await s.call_tool(name, args)).content[0].text)
            if concurrent:
                async with anyio.create_task_group() as tg:
                    for i, (name, args) in enumerate(calls):
                        tg.start_soon(one, i, name, args)
            else:
                for i, (name, args) in enumerate(calls):
                    await one(i, name, args)
            return results


def mcp(env: dict, calls: list[tuple[str, dict]], concurrent: bool = False):
    return anyio.run(_mcp, env, calls, concurrent)


def test_mcp_pays_only_lookproof_without_any_setting(api, key, monkeypatch):
    monkeypatch.setenv("FAKE_PAY_TO", OTHER_PAY_TO)
    (res,) = mcp({"X402_PAY": "1", "PRIVATE_KEY": key}, [("spf", {"domain": "example.com"})])
    assert res["error"].startswith(f"Refused: /v1/mail/spf asks for payment to {OTHER_PAY_TO}")
    assert signed() == []


def test_mcp_empty_allowlist_pays_no_one(api, key):
    (res,) = mcp({"X402_PAY": "1", "PRIVATE_KEY": key, "PAYTO_ALLOWLIST": ""}, [("spf", {"domain": "example.com"})])
    assert res["error"].startswith("Refused:") and "allowlist is empty" in res["error"]
    assert signed() == []


def test_mcp_refuses_upfront(api, key, monkeypatch):
    monkeypatch.setenv("FAKE_PAYMENT_FLOW", "upfront")
    (res,) = mcp({"X402_PAY": "1", "PRIVATE_KEY": key}, [("spf", {"domain": "example.com"})])
    assert res["error"].startswith("Refused:") and "upfront" in res["error"]
    assert signed() == []


@pytest.mark.parametrize("knob, value", [("FAKE_ASSET_TRANSFER_METHOD", "permit2"), ("FAKE_MAX_TIMEOUT", "86400")])
def test_mcp_refuses_other_transfer_terms(api, key, monkeypatch, knob, value):
    monkeypatch.setenv(knob, value)
    (res,) = mcp({"X402_PAY": "1", "PRIVATE_KEY": key}, [("spf", {"domain": "example.com"})])
    assert res["error"].startswith("Refused:") and ("assetTransferMethod" in res["error"]
                                                    or "maxTimeoutSeconds" in res["error"]), res
    assert signed() == [] and fake_lookproof.paid_log == []


def test_mcp_unknown_outcome_blocks_new_payments_in_the_session_and_after_restart(api, key, monkeypatch):
    monkeypatch.setenv("FAKE_SETTLE_THEN_STATUS", "504")
    env = {"X402_PAY": "1", "PRIVATE_KEY": key}
    rec = {"record": "v=spf1 -all"}
    first, retry, other = mcp(env, [("spf_parse", rec), ("spf_parse", rec), ("mx", {"domain": "example.com"})])
    assert first["error"].startswith("Possibly paid $0.002"), first
    for res in (retry, other):
        assert res["error"].startswith("Not paid:") and "outcome is unknown" in res["error"], res
    assert len(signed()) == 1
    monkeypatch.delenv("FAKE_SETTLE_THEN_STATUS")
    (restarted,) = mcp(env, [("spf_parse", rec)])  # a new server process remembers it
    assert "outcome is unknown" in restarted["error"] and len(signed()) == 1
    expire_pending(api.pending)
    reconciled, fresh = mcp(env, [("spf_parse", rec), ("spf_parse", rec)])
    assert reconciled["error"].startswith("Not paid:") and "was settled" in reconciled["error"]
    assert fresh["cost_usd"] == 0.002 and len(fake_lookproof.paid_log) == 2


def test_mcp_journal_keeps_no_pasted_record(api, key, monkeypatch):
    # The journal names a POST call by a hash of its body, so a pasted record is never written to disk.
    monkeypatch.setenv("FAKE_STATUS", "503")
    record = "v=spf1 include:_spf.example.net -all"
    (res,) = mcp({"X402_PAY": "1", "PRIVATE_KEY": key}, [("spf_parse", {"record": record})])
    assert res["error"].startswith("Possibly paid")
    text = api.pending.read_text()
    assert "/v1/mail/spf-parse" in text and "_spf.example.net" not in text


def test_mcp_journal_and_output_keep_no_pasted_headers(api, key, monkeypatch, capfd):
    # Pasted email headers can hold personal data: the journal keeps only a hash, nothing is logged.
    monkeypatch.setenv("FAKE_STATUS", "503")
    headers = ("Received: from mail.example.net (mail.example.net [192.0.2.7])\r\n"
               "From: Jane Example <jane.secret@example.org>\r\nSubject: quarterly-payroll-x7\r\n\r\n")
    (res,) = mcp({"X402_PAY": "1", "PRIVATE_KEY": key}, [("email_headers", {"headers": headers})])
    assert res["error"].startswith("Possibly paid $0.002"), res
    assert fake_lookproof.requests_log[-1]["path"] == "/v1/mail/header-parse"
    text = api.pending.read_text()
    assert "POST /v1/mail/header-parse? body-sha256:" in text
    out = capfd.readouterr()
    for secret in ("jane.secret", "quarterly-payroll-x7", "192.0.2.7"):
        assert secret not in text and secret not in out.out and secret not in out.err


def test_mcp_overlapping_identical_calls_pay_once(api, key, monkeypatch):
    monkeypatch.setenv("FAKE_PAID_DELAY", "1.5")
    results = mcp({"X402_PAY": "1", "PRIVATE_KEY": key},
                  [("spf", {"domain": "example.com"}), ("spf", {"domain": "example.com"}),
                   ("mx", {"domain": "example.com"})], concurrent=True)
    paid = [r for r in results if "cost_usd" in r]
    refused = [r for r in results if "error" in r]
    assert len(paid) == 2 and len(refused) == 1, results
    assert "already being paid" in refused[0]["error"]
    assert sorted(p["path"] for p in fake_lookproof.paid_log) == ["/v1/mail/mx", "/v1/mail/spf"]


def test_mcp_never_pays_more_than_the_tool_price(api, key, monkeypatch):
    monkeypatch.setenv("FAKE_SWITCH_PRICE_FACTOR", "2")  # the paid 402 asks double the quote
    (res,) = mcp({"X402_PAY": "1", "PRIVATE_KEY": key, "MAX_SPEND_USD": "1"}, [("spf", {"domain": "example.com"})])
    assert res["error"].startswith("Not paid: the payment terms changed"), res
    assert signed() == []


# --- README snippets and advertised prices ------------------------------------------

def readme_snippet(lang: str) -> str:
    text = (ROOT / "quickstart/README.md").read_text()
    start = text.index(f"```{lang}\n") + len(f"```{lang}\n")
    return text[start:text.index("```", start)]


def run_snippet(lang: str, url: str, key: str) -> subprocess.CompletedProcess:
    code = readme_snippet(lang).replace("https://api.lookproof.dev", url)
    key = key if key.startswith("0x") else "0x" + key  # the snippets expect a 0x-prefixed key
    if lang == "python":
        return run([sys.executable, "-c", code], ROOT / "quickstart/python", {"PRIVATE_KEY": key})
    return subprocess.run(["node", "--input-type=module-typescript", "-"], input=code, cwd=TS_DIR, text=True,
                          capture_output=True, timeout=120, env={**os.environ, **OFFLINE, "PRIVATE_KEY": key})


SNIPPETS = ["python", pytest.param("typescript", marks=pytest.mark.skipif(
    not HAVE_TS, reason="needs node and `npm ci` in quickstart/typescript"))]


@pytest.mark.parametrize("lang", SNIPPETS)
def test_readme_snippet_pays_the_advertised_price_to_lookproof(api, key, lang):
    r = run_snippet(lang, api.url, key)
    assert r.returncode == 0, r.stdout + r.stderr
    assert [(p["amount"], p["to"].lower()) for p in fake_lookproof.paid_log] == [("80000", PAY_TO.lower())]


@pytest.mark.parametrize("lang", SNIPPETS)
@pytest.mark.parametrize("knob, value", [("FAKE_PAY_TO", OTHER_PAY_TO), ("FAKE_PRICE_FACTOR", "1.25"),
                                          ("FAKE_PRICE_FACTOR", "12.5"), ("FAKE_PAYMENT_FLOW", "upfront")])
def test_readme_snippet_signs_nothing_else(api, key, monkeypatch, lang, knob, value):
    monkeypatch.setenv(knob, value)
    r = run_snippet(lang, api.url, key)
    # Refused by the snippet's own policy or spend cap, not by some other failure.
    assert r.returncode != 0 and ("filtered out by policies" in r.stderr or "max_amount_per_payment" in r.stderr
                                  or "maxAmountPerPayment" in r.stderr), r.stderr[-500:]
    assert signed() == [] and fake_lookproof.paid_log == []


def test_advertised_prices_in_the_examples_match_the_price_list():
    health = ENDPOINTS["domain.health"]["price"]["amount"]  # docs/endpoints.json, generated from the API
    assert health == HEALTH_PRICE
    qs = (ROOT / "quickstart/python/quickstart.py").read_text()
    assert re.search(r"^PRICE = (\d+)", qs, re.M)[1] == str(health)
    assert re.search(r"^const PRICE = (\d+)n;", (TS_DIR / "quickstart.ts").read_text(), re.M)[1] == str(health)
    assert re.search(r"^PRICE = (\d+)", (ROOT / "domain-monitor/monitor.py").read_text(), re.M)[1] == str(health)
    for lang in ("python", "typescript"):
        assert re.search(r"PRICE = (\d+)n?;?", readme_snippet(lang))[1] == str(health)
    by_path = {e["path"]: e["price"].get("amount") for e in ENDPOINTS.values()}
    tools = re.findall(r'await call\("(?:GET|POST)", "([^"]+)", ([0-9.]+)',
                       (ROOT / "mcp-server/src/lookproof_mcp/server.py").read_text())
    assert len(tools) == 24 and all(round(float(usd) * 1e6) == by_path[path] for path, usd in tools)


def test_readmes_name_lookproofs_pay_to():
    for f in ("README.md", "quickstart/README.md"):
        assert PAY_TO in (ROOT / f).read_text(), f


SECRET_RPC = "http://user:hunter2@127.0.0.1:9/v2/RPCKEY123?apikey=QUERYKEY456"  # a dead port, like a keyed provider URL


def _assert_rpc_secrets_hidden(text: str) -> None:
    assert "could not check" in text, text
    for secret in ("hunter2", "RPCKEY123", "QUERYKEY456", "user:"):
        assert secret not in text, f"the RPC URL's {secret!r} leaked into the message"


def test_rpc_url_secrets_never_reach_the_output(api, key, monkeypatch):
    # Keyed RPC providers put the API key in the path or query: only scheme and host may be shown.
    monkeypatch.setenv("FAKE_STATUS", "503")
    quickstart("python", "--pay", env={"PRIVATE_KEY": key})
    monkeypatch.delenv("FAKE_STATUS")
    expire_pending(api.pending)
    r = quickstart("python", "--pay", env={"PRIVATE_KEY": key, "BASE_RPC_URL": SECRET_RPC})
    _assert_rpc_secrets_hidden(r.stdout + r.stderr)
    assert "127.0.0.1" in r.stdout + r.stderr, "the host is named so the user knows which RPC failed"
    (res,) = mcp({"X402_PAY": "1", "PRIVATE_KEY": key, "BASE_RPC_URL": SECRET_RPC}, [("spf", {"domain": "example.com"})])
    _assert_rpc_secrets_hidden(res["error"])
    if HAVE_TS:
        ts = quickstart("typescript", "--pay", env={"PRIVATE_KEY": key, "BASE_RPC_URL": SECRET_RPC})
        _assert_rpc_secrets_hidden(ts.stdout + ts.stderr)
    assert len(signed()) == 1
