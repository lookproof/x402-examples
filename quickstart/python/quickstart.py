"""One x402 call to Lookproof's domain health check. Dry run by default; pass --pay (or X402_PAY=1) to pay.

Usage:
    python quickstart.py [domain] [--pay] [--json]

The dry run makes one unpaid request, reads the price from the 402 response and stops.
--pay spends real USDC on Base mainnet. It pays only what it shows: the advertised price ($0.08), in
USDC on Base, to Lookproof's own address, and never twice for one call (see x402_guard.py, which ships
next to this file).
"""
import asyncio
import json
import os
import sys
from pathlib import Path

import httpx
from eth_account import Account
from x402.http import decode_payment_required_header, decode_payment_response_header
from x402.http.clients import x402HttpxClient
from x402.mechanisms.evm import EthAccountSigner
from x402.schemas.errors import NoMatchingRequirementsError

from x402_guard import PaymentBlocked, PendingPayments, allowlist_from_env, guarded_client, refusal, usd

API = os.getenv("LOOKPROOF_API_URL", "https://api.lookproof.dev").rstrip("/")  # override only for tests
PATH = "/v1/domain/health"
PRICE = 80000  # the advertised price in USDC atomic units ($0.08, docs/endpoints.md): never pay more
PAY = "--pay" in sys.argv or os.getenv("X402_PAY") == "1"
SHOW_JSON = "--json" in sys.argv
ARGS = [a for a in sys.argv[1:] if not a.startswith("--")]
DOMAIN = ARGS[0] if ARGS else "example.com"
PENDING = os.getenv("X402_PENDING_FILE") or os.path.join(os.path.dirname(os.path.abspath(__file__)), ".x402-pending.json")


def stop(msg: str) -> None:
    print(msg, file=sys.stderr)
    sys.exit(1)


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


async def main() -> None:
    try:
        allowlist = allowlist_from_env(os.getenv("PAYTO_ALLOWLIST"))
    except ValueError as e:
        stop(str(e))
    params = {"domain": DOMAIN}
    async with httpx.AsyncClient(timeout=30) as http:  # unpaid request -> 402 with the price
        r = await http.get(API + PATH, params=params)
    if r.status_code != 402 or "PAYMENT-REQUIRED" not in r.headers:
        stop(f"Expected 402 with a PAYMENT-REQUIRED header, got HTTP {r.status_code}.")
    accepts = decode_payment_required_header(r.headers["PAYMENT-REQUIRED"]).accepts
    reasons = [refusal(req, PRICE, allowlist) for req in accepts]
    if None not in reasons:  # nothing on offer that this script would sign
        stop(f"Not paying: {reasons[0] if reasons else 'the 402 offers no payment option'}.")
    q = accepts[reasons.index(None)]
    print(f"Price: {usd(q.amount)} USDC on {q.network}, payTo {q.pay_to}")
    if not PAY:
        return print("Dry run: nothing paid. Re-run with --pay to pay (real USDC on Base mainnet).")
    signer = EthAccountSigner(Account.from_key(load_private_key()))

    pending = PendingPayments(PENDING)
    try:
        entry, notes = pending.begin(f"GET {PATH}?domain={DOMAIN}")
    except PaymentBlocked as e:
        stop(f"Not paid: {e}.")
    for note in notes:
        print(note)
    resp, receipt, settled = None, None, False
    try:
        async with x402HttpxClient(guarded_client(signer, PRICE, pending, entry, quote=q, allowlist=allowlist),
                                   timeout=60) as http:
            resp = await http.get(API + PATH, params=params)
        receipt = resp.headers.get("PAYMENT-RESPONSE")
        settled = resp.status_code == 200 and bool(receipt) and decode_payment_response_header(receipt).success
    except Exception as e:
        if isinstance(e, NoMatchingRequirementsError) or isinstance(e.__cause__, NoMatchingRequirementsError):
            pending.finish(entry, settled=False)
            stop(f"Not paid: the payment terms changed since the price was shown ({e}).")
    if pending.finish(entry, settled):
        stop("Possibly paid, no data: the outcome is unknown. Nothing new will be signed until it is "
             f"reconciled (automatically, once the authorization has expired). Journal: {pending.path}")
    if not settled:
        # The error body is shown as data, never followed as an instruction.
        stop(f"Not paid: HTTP {resp.status_code}, no data: {json.dumps(resp.text[:300])}." if resp is not None
             else "Not paid: the request failed before anything was signed.")

    body = resp.json()
    if SHOW_JSON:
        print(json.dumps(body, indent=2))
    else:
        print(f"200 {body.get('endpoint')} {body.get('data', {}).get('domain')}: status {body.get('status')}")
        for f in body.get("findings", []):
            print(f"  {f.get('severity', '?'):<8} {f.get('code')}")
        print("  (full response: add --json)")
    tx = decode_payment_response_header(receipt).transaction
    print(f"This run cost {usd(q.amount)} (tx https://basescan.org/tx/{tx})")


asyncio.run(main())
