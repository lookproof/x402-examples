# Domain monitor

Checks a list of domains with Lookproof's domain health check and alerts you when SPF, DKIM, DMARC or MTA-STS changes or gets weaker. Made for a daily cron job: each run checks every domain once, compares the result with the previous run and keeps the latest result per domain in a small state file.

Alerts go to stdout, Discord, Telegram or email (any combination).

Cost: $0.08 per domain per run (`/v1/domain/health`), so 3 domains checked daily cost $0.24 a day, $7.20 per 30 days.

## What it compares

| Check | Compared | Counted as weaker |
|---|---|---|
| SPF | the record and its `all` qualifier | `-all` becomes `~all`, `?all`, no `all` or `+all`; the record disappears; the record becomes invalid (too many DNS lookups, syntax error, multiple records, include loop) |
| DKIM | keys found on common selectors (type, size, revoked, testing, a hash of the key) | a selector disappears, is revoked, its key gets shorter, or switches to testing |
| DMARC | the record, the policy that applies, `pct`, test mode, subdomain policy | `reject` becomes `quarantine` or `none`; `pct` drops; test mode switches on; the record disappears |
| MTA-STS | the record, policy id, mode, `max_age`, policy MX patterns | `enforce` becomes `testing` or `none`; the policy can no longer be fetched; an MX host is no longer covered; the record disappears |

Any other difference (a new SPF include, a rotated DKIM key, a new DMARC report address) is reported as `CHANGED`. Set `ALERT_ON=weaker` to alert only on `WEAKER`.

If one section of a check fails (for example a DNS timeout), it is reported as `UNKNOWN` and the previous value is kept, so a temporary failure never shows up as "record removed". DKIM is found by trying common selector names; a domain whose selector is not on that list shows "no DKIM key found" on every run, which is not a change.

The first run for a domain records a baseline and sends no alert.

## A cheaper alternative: $0.05 per domain

The monitor uses `/v1/domain/health` ($0.08) because one call covers everything it compares, and DKIM selector discovery means you do not need to know your selectors. If you know them, two smaller calls cover the same four checks for $0.05 per domain:

| Call | Price | Covers |
|---|---|---|
| `GET /v1/mail/check?domain=...&dkim_selectors=s1&dkim_selectors=s2` | $0.03 | MX, SPF, DMARC, and DKIM for the selectors you pass (up to 5) |
| `GET /v1/mail/mta-sts?domain=...` | $0.02 | MTA-STS and TLS-RPT |

Trade-offs:

- You must list your DKIM selectors (look at the `DKIM-Signature: ... s=` header of a mail you sent). A selector you do not list is never checked, so a new selector added by your mail provider goes unnoticed.
- DNSSEC, PTR, BIMI and CAA are not included (the monitor does not compare them anyway).
- Two payments per domain instead of one.

To switch, change `quote()` and `pay_and_check()` in `monitor.py` to make both calls, and build the posture from the `mail.check` result (`data.spf`, `data.dmarc`, and `data.dkim`, which is a list of keys rather than `{"found": [...]}`) plus the `mail.mta_sts` result (`data`). Response formats are in [`../docs/endpoints.md`](../docs/endpoints.md). `mail.check` lists sections that failed in `data.incomplete`; treat those like a failed section here (unknown, previous value kept). Set `EXPECTED_PRICE` to the price of each call.

## Setup

Use a dedicated wallet with a few dollars of USDC on Base mainnet. Never your main wallet.

```bash
cd domain-monitor
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

# The wallet key in a file only you can read:
install -m 600 /dev/null ~/.lookproof-wallet.key
nano ~/.lookproof-wallet.key        # paste the private key, save

cp domains.example.txt domains.txt  # one domain per line
```

Copy [`../.env.example`](../.env.example) to `../.env` and fill in the monitor settings:

| Variable | Default | Effect |
|---|---|---|
| `DOMAINS` or `DOMAINS_FILE` | | Comma-separated domains, or a file with one per line. Arguments on the command line win. At most 50. |
| `X402_PAY` | off | Without `X402_PAY=1` (or `--pay`), the monitor shows the cost per run and stops. With it, the monitor spends real USDC on Base mainnet. |
| `PRIVATE_KEY_FILE` / `PRIVATE_KEY` | | The wallet key: a file only you can read (recommended), or the key itself. |
| `MAX_SPEND_USD` | `0.10` | Budget per run. A run that would cost more is refused before anything is paid. Set it to at least $0.08 times the number of domains. Each single payment is capped at $0.08 regardless. |
| `PAYTO_ALLOWLIST` | Lookproof's address | The addresses the monitor may pay. Unset, only Lookproof's own `payTo` is paid; a comma-separated list replaces it; set but empty pays no one. See [pinning the receiving address](../README.md#pinning-the-receiving-address-payto_allowlist). |
| `X402_PENDING_FILE` | `.x402-pending.json` here | Journal of signed payments whose outcome is not known yet (see Safety). |
| `BASE_RPC_URL` | `https://mainnet.base.org` | Base RPC used to reconcile such a payment. |
| `STATE_FILE` | `.monitor-state.json` here | Latest result per domain (public DNS data only, mode 600). |
| `ALERT_ON` | `change` | `change` alerts on any difference; `weaker` only on weaker or unknown. |
| `DELIVERY` | `stdout` | Comma-separated: `stdout`, `discord`, `telegram`, `email`. |
| `DISCORD_WEBHOOK_URL` | | Discord channel webhook (Channel settings, Integrations, Webhooks). |
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` | | A bot from @BotFather and the chat it should write to. |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `MAIL_FROM`, `MAIL_TO` | port `587` | Email via SMTP with STARTTLS (port 465: implicit TLS). |

Test the alert channels first. This is free: it calls no API and sends one test message.

```bash
set -a; . ../.env; set +a
.venv/bin/python monitor.py --test-alert
```

## Run

```bash
set -a; . ../.env; set +a
.venv/bin/python monitor.py                 # dry run: domains, price, cost per run
.venv/bin/python monitor.py --pay           # checks every domain once and pays
```

Dry run:

```
3 domains x $0.080 = $0.240 per run ($7.20 per 30 days if run daily). USDC on eip155:8453, payTo 0x5bE2bE9f95549A2D69951d24A2B3901D1df1Bc05
Dry run: nothing paid. Re-run with --pay (or X402_PAY=1) to check the domains.
```

First paid run (the `example.com` lines are the live API's answer on 2026-12-12; values depend on the domain):

```
3 domains x $0.080 = $0.240 per run ($7.20 per 30 days if run daily). USDC on eip155:8453, payTo 0x5bE2bE9f95549A2D69951d24A2B3901D1df1Bc05
example.com: baseline recorded
  SPF      -all (fail)
  DKIM     amazonses (revoked), default (revoked), dkim (revoked), fm1 (revoked), fm2 (revoked), fm3 (revoked), google (revoked), k1 (revoked), k2 (revoked), k3 (revoke...
  DMARC    p=reject
  MTA-STS  no MTA-STS record
...
This run cost $0.240 (3 payments, last tx https://basescan.org/tx/0x<transaction-hash>)
```

A later run with changes (the alert text, sent to every channel in `DELIVERY`):

```
Lookproof monitor: 2 weaker, 1 changed, 0 not checked
[WEAKER] example.com DMARC: p=reject -> p=none
[WEAKER] example.com SPF: -all (fail) -> ~all (softfail)
[CHANGED] example.org DKIM: selector1 (rsa 2048 bit) -> selector1 (rsa 2048 bit), selector2 (rsa 2048 bit)
```

The exit code is 0 when every domain was checked and every alert was delivered, otherwise 1 (so cron can mail you about failures).

## Cron

Once a day at 06:17. Only one run at a time: if a run is still going when the next one starts, the new one stops without checking or paying anything (exit code 1).

```cron
17 6 * * * cd /path/to/x402-examples/domain-monitor && set -a && . ../.env && set +a && X402_PAY=1 .venv/bin/python monitor.py >> monitor.log 2>&1
```

## Safety

- Only exact USDC on Base, only to Lookproof's own `payTo` (or your `PAYTO_ALLOWLIST`), never more than the advertised $0.08 per check and never with `paymentFlow` `upfront`, an `assetTransferMethod` other than `eip3009` or a `maxTimeoutSeconds` outside 1..300. Every payment is locked to the amount, asset, network and `payTo` of the 402 response for that domain.
- The whole run is checked against `MAX_SPEND_USD` before the first payment. A domain whose check fails after the payment was signed still counts toward the cap.
- Never twice for one check: each signed payment is written to the journal (`X402_PENDING_FILE`) before it is sent and removed once the API confirms it. If the outcome of a payment is unknown (a timeout, a lost response, a crash), the run stops there, and later runs sign nothing until the authorization has expired and the USDC contract on Base says whether it was used. If it was, the next run skips that domain once (it was paid, but the result was lost) and checks the others.
- A lock file next to `STATE_FILE` keeps two runs from overlapping, so a slow run and the next cron run never pay for the same domains.
- Lookproof settles only when it returns a result, so a failed check (`503`) is not charged.
- DNS records are written by the owner of each domain. Alerts quote them as plain text (control characters removed, `@` mentions and backticks neutralized, length capped) and nothing in them is ever followed. Discord alerts are sent with mentions disabled; Telegram alerts without formatting.
- Error messages never include the Discord webhook URL or the Telegram bot token.
