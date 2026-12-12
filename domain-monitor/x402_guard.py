"""Safe x402 payments to Lookproof: who may be paid, how much, and never twice for one call.

The same file ships with every example (quickstart/python, domain-monitor and the MCP server), so each
folder works on its own; tests/test_payment_safety.py checks that the copies are identical.

1. payment_policy() lets the x402 client sign only: scheme exact, USDC on Base, a payTo on the
   allowlist (Lookproof's own address unless PAYTO_ALLOWLIST replaces it; an empty allowlist pays no
   one), an amount no higher than the advertised price, paymentFlow "authorization" ("upfront"
   settles before the data is sent), assetTransferMethod "eip3009" (the only kind the journal can
   reconcile) and maxTimeoutSeconds within 1..300 (so an unresolved payment blocks for minutes, not years).
2. PendingPayments keeps a small journal file. Every signed authorization is written to it before it
   is sent and removed once the API confirms settlement. An entry that stays behind (timeout, lost
   response, crash) has an unknown outcome, and no new payment is signed until it is reconciled:
   after the authorization's validBefore has passed on Base, the USDC contract's authorizationState
   says whether its nonce was used (paid) or not (it can never be paid). A retry of the same call that
   finds its earlier payment was settled pays nothing; the next call pays as usual.
3. If the API declares the payment-identifier extension, each payment carries an id that stays the
   same across attempts at the same call, so the API can deduplicate as well.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any

try:
    import fcntl  # POSIX: the journal is locked across processes
except ImportError:  # Windows: one process at a time
    fcntl = None

LOOKPROOF_PAY_TO = "0x5bE2bE9f95549A2D69951d24A2B3901D1df1Bc05"  # Lookproof's receiving address on Base
PAY_TO_ALLOWLIST = frozenset({LOOKPROOF_PAY_TO.lower()})
BASE_MAINNET = "eip155:8453"
USDC_ON_BASE = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"  # canonical USDC, 6 decimals
AUTHORIZATION_STATE = "0xe94a0102"  # USDC authorizationState(address,bytes32), EIP-3009
PAYMENT_IDENTIFIER = "payment-identifier"
STALE_RESERVATION = 600  # seconds: a reservation that never got signed is dropped after this
MAX_TIMEOUT_SECONDS = 300  # longest authorization window signed (Lookproof's 402s ask for 300)


def usd(atomic: int | str) -> str:
    return f"${int(atomic) / 1e6:.3f}"


def allowlist_from_env(value: str | None) -> frozenset[str]:
    """The payTo allowlist from PAYTO_ALLOWLIST: unset (None) is Lookproof's own address; a comma-separated
    list replaces it; set but empty pays no one. Raises ValueError for an entry that is not an address."""
    if value is None:
        return PAY_TO_ALLOWLIST
    entries = [a.strip() for a in value.split(",") if a.strip()]
    bad = [a for a in entries if not re.fullmatch(r"0x[0-9a-fA-F]{40}", a)]
    if bad:
        raise ValueError(f"PAYTO_ALLOWLIST has an entry that is not an address: {bad[0]!r}")
    return frozenset(a.lower() for a in entries)


def refusal(req: Any, max_amount: int, allowlist: frozenset[str] = PAY_TO_ALLOWLIST) -> str | None:
    """Why `req` (x402 v2 payment requirements) may not be signed, or None if it may.

    max_amount is the advertised price in USDC atomic units (6 decimals)."""
    if not allowlist:
        return "the payTo allowlist is empty, so no address may be paid"
    if req.scheme != "exact" or req.network != BASE_MAINNET or str(req.asset).lower() != USDC_ON_BASE:
        return f"only exact USDC on Base ({BASE_MAINNET}) is paid, not {req.scheme} {req.asset} on {req.network}"
    if str(req.pay_to).lower() not in allowlist:
        return f"payTo {req.pay_to} is not in the allowlist"
    try:
        amount = int(req.amount)
    except (TypeError, ValueError):
        return f"amount {req.amount!r} is not a number"
    if amount < 0 or amount > max_amount:
        return f"{usd(amount)} is more than the advertised {usd(max_amount)}"
    flow = (req.extra or {}).get("paymentFlow")
    if flow not in (None, "authorization"):
        return f'paymentFlow "{flow}" settles before the data is sent; only "authorization" is paid'
    method = (req.extra or {}).get("assetTransferMethod")
    if method not in (None, "eip3009"):
        return f'assetTransferMethod {method!r} is not paid; only "eip3009" (USDC transferWithAuthorization) is'
    timeout = req.max_timeout_seconds
    if type(timeout) is not int or not 1 <= timeout <= MAX_TIMEOUT_SECONDS:
        return f"maxTimeoutSeconds {timeout!r} is outside 1..{MAX_TIMEOUT_SECONDS}"
    return None


def payment_policy(max_amount: int, quote: Any = None, allowlist: frozenset[str] = PAY_TO_ALLOWLIST):
    """x402 client policy: keep only requirements refusal() accepts and, given a quote, with exactly its terms."""
    def same_as_quote(r) -> bool:
        return quote is None or (r.amount == quote.amount and r.network == quote.network
                                 and r.asset.lower() == quote.asset.lower() and r.pay_to.lower() == quote.pay_to.lower())

    def policy(version: int, reqs: list) -> list:
        if version != 2:
            return []  # x402 v1 requirements are never paid
        return [r for r in reqs if refusal(r, max_amount, allowlist) is None and same_as_quote(r)]
    return policy


class PaymentBlocked(Exception):
    """Nothing was signed: an earlier payment is unresolved, or the same call is being paid right now."""


class AlreadyPaid(PaymentBlocked):
    """Nothing was signed: this call's earlier payment turned out to be settled (its data was lost)."""


def _alive(pid: int) -> bool:
    if os.name != "posix":
        return True  # cannot tell safely on Windows; the age limit drops stale reservations
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _host_only(url: str) -> str:
    """Scheme and host of a URL. Keyed RPC providers put the key in the path, query or userinfo: never shown."""
    from urllib.parse import urlsplit
    try:
        parts = urlsplit(url)
        return f"{parts.scheme}://{parts.hostname}" if parts.hostname else "the configured URL"
    except ValueError:
        return "the configured URL"


def _when(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def authorization_used(rpc_url: str, authorizer: str, nonce: str, valid_before: int) -> bool | None:
    """Ask USDC on Base whether this authorization was used. None while it could still settle."""
    import httpx

    def rpc(method: str, params: list) -> Any:
        r = httpx.post(rpc_url, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, timeout=15)
        r.raise_for_status()
        body = r.json()
        if "result" not in body:
            raise RuntimeError(f"{method}: {body.get('error')}")
        return body["result"]

    block = rpc("eth_getBlockByNumber", ["latest", False])
    if int(block["timestamp"], 16) <= int(valid_before):
        return None  # the chain has not passed validBefore yet: it can still be settled
    data = (AUTHORIZATION_STATE + authorizer.lower().removeprefix("0x").rjust(64, "0")
            + nonce.lower().removeprefix("0x").rjust(64, "0"))
    used = rpc("eth_call", [{"to": USDC_ON_BASE, "data": data}, block["number"]])
    return int(used, 16) != 0


class PendingPayments:
    """Journal of signed payments whose outcome is not known yet. See the module docstring."""

    def __init__(self, path: str, rpc_url: str | None = None):
        self.path = os.path.expanduser(path)
        self.rpc_url = rpc_url or os.getenv("BASE_RPC_URL") or "https://mainnet.base.org"
        self._mine: set[str] = set()  # reservations this process is paying right now

    @contextmanager
    def _state(self):
        """The journal, read and written back under an exclusive lock."""
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        with open(self.path + ".lock", "a") as lock:
            if fcntl:
                fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                try:
                    with open(self.path) as f:
                        state = json.load(f)
                except FileNotFoundError:
                    state = {}
                state.setdefault("entries", [])
                state.setdefault("payment_ids", {})  # call key -> id to reuse after an unpaid attempt
                yield state
                tmp = f"{self.path}.{os.getpid()}.tmp"
                with open(tmp, "w") as f:
                    json.dump(state, f, indent=1)
                os.replace(tmp, self.path)
            finally:
                if fcntl:
                    fcntl.flock(lock, fcntl.LOCK_UN)

    def begin(self, key: str) -> tuple[dict, list[str]]:
        """Reserve a payment for the call `key` (e.g. path and query).

        Returns the reservation and notes about earlier payments that were reconciled now.
        Raises PaymentBlocked, with nothing signed, if an earlier payment is still unresolved, if the
        same call is being paid right now, or if this call's earlier payment turned out to be settled.
        """
        notes: list[str] = []
        blocked, error = None, PaymentBlocked
        with self._state() as state:
            now = time.time()
            for e in list(state["entries"]):
                if e["id"] in self._mine:
                    if e["key"] == key:
                        blocked = f"the same call ({key}) is already being paid"
                        break
                    continue
                if not e.get("nonce"):  # reserved by another process, not signed (yet)
                    if now - e["created"] < STALE_RESERVATION and _alive(e["pid"]) and e["pid"] != os.getpid():
                        blocked = f"another process is paying for {e['key']} right now; try again in a moment"
                        break
                    state["entries"].remove(e)  # it never signed anything
                    continue
                what = f"an earlier payment of {usd(e['amount'])} for {e['key']}"
                try:
                    used = (None if now <= e["valid_before"]
                            else authorization_used(self.rpc_url, e["from"], e["nonce"], e["valid_before"]))
                except Exception as err:
                    blocked = (f"{what}: its outcome is unknown, and the Base RPC at {_host_only(self.rpc_url)} could not "
                               f"check it ({type(err).__name__}). Set BASE_RPC_URL to a working Base RPC")
                    break
                if used is None:
                    blocked = (f"{what}: its outcome is unknown, and it can still settle until "
                               f"{_when(e['valid_before'])}. Nothing new is signed before it is reconciled")
                    break
                state["entries"].remove(e)
                if used:
                    note = (f"{what} (signed {_when(e['signed'])}) was settled: it was paid, but its data was lost. "
                            f"See the wallet {e['from']} on basescan.org")
                    if e["key"] == key:
                        blocked = note + ". This retry pays nothing; run the call again to pay for fresh data"
                        error = AlreadyPaid
                        break
                else:
                    note = f"{what} (signed {_when(e['signed'])}) never settled: it was not paid and now never can be"
                    state["payment_ids"][e["key"]] = e.get("payment_id")
                notes.append(note)
            if blocked is None:
                entry = {"id": secrets.token_hex(8), "key": key, "pid": os.getpid(), "created": now,
                         "payment_id": state["payment_ids"].pop(key, None) or "lookproof_" + secrets.token_hex(16)}
                state["entries"].append(entry)
                self._mine.add(entry["id"])
        if blocked is not None:
            raise error(blocked)
        return entry, notes

    def record(self, entry: dict, payload: Any) -> None:
        """Hook after an authorization is signed and before it is sent: write it to the journal.

        Raises (and so stops the payment) if the reservation already holds a signed authorization."""
        auth = payload.payload["authorization"]
        with self._state() as state:
            mine = next((e for e in state["entries"] if e["id"] == entry["id"]), None)
            if mine is None or mine.get("nonce"):
                raise PaymentBlocked("refusing to sign a second authorization for the same call")
            mine.update(nonce=auth["nonce"], valid_before=int(auth["validBefore"]), amount=int(auth["value"]),
                        pay_to=auth["to"], signed=time.time(), **{"from": auth["from"]})

    def finish(self, entry: dict, settled: bool) -> bool:
        """End a reservation. settled=True: the API confirmed the payment. Otherwise a signed payment stays
        in the journal with an unknown outcome. Returns True if one was signed and stays unresolved."""
        self._mine.discard(entry["id"])
        with self._state() as state:
            mine = next((e for e in state["entries"] if e["id"] == entry["id"]), None)
            if mine is None:
                return False
            if settled or not mine.get("nonce"):
                state["entries"].remove(mine)
                return False
            return True


class PaymentIdentifier:
    """x402 client extension: send the call's payment id when the API declares payment-identifier."""

    key = PAYMENT_IDENTIFIER
    hooks = None
    transport_hooks = None

    def __init__(self, payment_id: str):
        self.payment_id = payment_id

    def enrich_payment_payload(self, payload: Any, payment_required: Any) -> Any:
        declared = (payment_required.extensions or {}).get(PAYMENT_IDENTIFIER)
        if not isinstance(declared, dict):
            return payload  # not declared: send nothing extra
        info = {**(declared.get("info") or {}), "id": self.payment_id}
        extensions = {**(payload.extensions or {}), PAYMENT_IDENTIFIER: {**declared, "info": info}}
        return payload.model_copy(update={"extensions": extensions})


def guarded_client(signer: Any, max_amount: int, pending: PendingPayments, entry: dict, quote: Any = None,
                   allowlist: frozenset[str] = PAY_TO_ALLOWLIST):
    """An x402 client that pays at most max_amount, only on Base, only the allowlist, and journals what it signs."""
    from x402 import x402Client
    from x402.mechanisms.evm.exact.register import register_exact_evm_client

    client = x402Client().set_spend_controls({"max_amount_per_payment": f"${max_amount / 1e6:.6f}"})
    client.register_policy(payment_policy(max_amount, quote, allowlist))
    register_exact_evm_client(client, signer, networks=BASE_MAINNET)
    client.register_extension(PaymentIdentifier(entry["payment_id"]))
    client.on_after_payment_creation(lambda ctx: pending.record(entry, ctx.payment_payload))
    return client
