# Quickstart: your first paid x402 call

One call to Lookproof's domain health check, `/v1/domain/health`, for $0.08 in USDC on Base. It runs MX, SPF, DMARC, DKIM selector discovery, MTA-STS with TLS-RPT, DNSSEC, reverse DNS, BIMI and CAA for one domain. No account and no API key: the payment is the credential.

The paid call itself is only a few lines.

**Python**

```python
import asyncio, os
from eth_account import Account
from x402 import x402Client
from x402.http.clients import x402HttpxClient
from x402.mechanisms.evm import EthAccountSigner
from x402.mechanisms.evm.exact.register import register_exact_evm_client

ALLOWLIST = {"0x5be2be9f95549a2d69951d24a2b3901d1df1bc05"}  # Lookproof's payTo; an empty set pays no one
PRICE = 80000  # the advertised $0.08 in USDC units (6 decimals): never pay more
USDC_ON_BASE = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"

def lookproof_only(version, reqs):
    return [r for r in reqs if version == 2 and r.scheme == "exact" and r.network == "eip155:8453"
            and r.asset.lower() == USDC_ON_BASE and r.pay_to.lower() in ALLOWLIST and int(r.amount) <= PRICE
            and (r.extra or {}).get("paymentFlow") in (None, "authorization")]

async def main():
    client = x402Client().set_spend_controls({"max_amount_per_payment": "$0.08"})
    client.register_policy(lookproof_only)
    signer = EthAccountSigner(Account.from_key(os.environ["PRIVATE_KEY"]))
    register_exact_evm_client(client, signer, networks="eip155:8453")
    async with x402HttpxClient(client, timeout=60) as http:
        r = await http.get("https://api.lookproof.dev/v1/domain/health", params={"domain": "example.com"})
        print(r.json())

asyncio.run(main())
```

**TypeScript**

```typescript
import { wrapFetchWithPaymentFromConfig } from "@x402/fetch";
import { ExactEvmScheme } from "@x402/evm";
import { privateKeyToAccount } from "viem/accounts";

const ALLOWLIST = new Set(["0x5be2be9f95549a2d69951d24a2b3901d1df1bc05"]); // Lookproof's payTo; empty pays no one
const PRICE = 80000n; // the advertised $0.08 in USDC units (6 decimals): never pay more
const USDC_ON_BASE = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const lookproofOnly = (version: number, reqs: any[]) => reqs.filter((r) => version === 2 && r.scheme === "exact"
  && r.network === "eip155:8453" && r.asset.toLowerCase() === USDC_ON_BASE && ALLOWLIST.has(r.payTo.toLowerCase())
  && BigInt(r.amount) <= PRICE && [undefined, "authorization"].includes(r.extra?.paymentFlow));

const account = privateKeyToAccount(process.env.PRIVATE_KEY as `0x${string}`);
const noRedirects: typeof fetch = (input, init) => fetch(input, { ...init, redirect: "manual" }); // signature stays with this URL
const fetchWithPayment = wrapFetchWithPaymentFromConfig(noRedirects, {
  schemes: [{ network: "eip155:8453", client: new ExactEvmScheme(account) }],
  policies: [lookproofOnly],
  spendControls: { maxAmountPerPayment: "$0.08" },
});
const res = await fetchWithPayment("https://api.lookproof.dev/v1/domain/health?domain=example.com");
console.log(await res.json());
```

Both snippets spend real USDC on Base mainnet. They sign only exact USDC on Base, only to Lookproof's own `payTo` (`0x5bE2bE9f95549A2D69951d24A2B3901D1df1Bc05`), at most the advertised $0.08 and never with `paymentFlow` `upfront`. Without the policy and the spending limit, an x402 client signs whatever a 402 asks, up to its default limit of $1 per payment, to any address.

The snippets make one call and never retry. If one fails after signing (a timeout, say), do not simply run it again: the payment may still settle, and a new run signs a second one. Check the wallet on basescan.org first. The full quickstart does that for you: [`python/quickstart.py`](python/quickstart.py) and [`typescript/quickstart.ts`](typescript/quickstart.ts) add a dry run, a payment locked to the terms they showed, a cost report and a journal of signed payments, so a payment with an unknown outcome blocks new payments until it is reconciled on Base.

## Before you start

Use a dedicated wallet with a few dollars of USDC on Base mainnet. Never your main wallet.
The facilitator pays the gas, so the wallet only needs USDC.

Store the key in a file only you can read, so it never sits in your shell history:

```bash
install -m 600 /dev/null ~/.lookproof-wallet.key
nano ~/.lookproof-wallet.key        # paste the private key, save
export PRIVATE_KEY_FILE=~/.lookproof-wallet.key
```

`PRIVATE_KEY=0x...` in the environment works too. The scripts never pay unless you ask them to:

| Setting | Default | Effect |
|---|---|---|
| `--pay` or `X402_PAY=1` | off | Without it, the script only shows the price (dry run). With it, the script spends real USDC on Base mainnet; there is no testnet path, because Lookproof's API is production only. |
| `PAYTO_ALLOWLIST` | Lookproof's address | The addresses the script may pay. Unset, only Lookproof's own `payTo` (`0x5bE2bE9f95549A2D69951d24A2B3901D1df1Bc05`) is paid. A comma-separated list replaces it; set but empty pays no one. See [pinning the receiving address](../README.md#pinning-the-receiving-address-payto_allowlist). |
| `X402_PENDING_FILE` | `.x402-pending.json` next to the script | Journal of signed payments whose outcome is not known yet (see below). |
| `BASE_RPC_URL` | `https://mainnet.base.org` | Base RPC used to reconcile a payment with an unknown outcome. |
| `--json` | off | Print the full JSON response instead of a summary. |

The scripts never pay more than the advertised price of the call ($0.08); there is no setting that raises it.

## Python

Requires Python 3.10+.

```bash
cd python
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python quickstart.py example.com          # dry run
.venv/bin/python quickstart.py example.com --pay    # pays $0.08
```

## TypeScript

Requires Node.js 22.18+ (runs `.ts` files directly, no build step).

```bash
cd typescript
npm install
node quickstart.ts example.com          # dry run
node quickstart.ts example.com --pay    # pays $0.08
```

## Expected output

Dry run (both languages; the `payTo` address is Lookproof's receiving wallet from the 402):

```
Price: $0.080 USDC on eip155:8453, payTo 0x5bE2bE9f95549A2D69951d24A2B3901D1df1Bc05
Dry run: nothing paid. Re-run with --pay to pay (real USDC on Base mainnet).
```

Paid call (the response lines match the live API as of 2026-12-12; values in `<>` vary):

```
Price: $0.080 USDC on eip155:8453, payTo 0x5bE2bE9f95549A2D69951d24A2B3901D1df1Bc05
200 domain.health example.com: status <ok|info|warning|error|unknown>
  <severity> <FINDING_CODE>
  (full response: add --json)
This run cost $0.080 (tx https://basescan.org/tx/0x<transaction-hash>)
```

Open the basescan link to see the USDC transfer on-chain. The full response (`--json`) has one section per check (`mx`, `spf`, `dmarc`, `dkim`, `mta_sts`, `dnssec`, `ptr`, `bimi`, `caa`, `provider`) and a list of findings; see [`../docs/endpoints.md`](../docs/endpoints.md#get-v1domainhealth-008) for an example.

## What happens under the hood

1. The script calls the endpoint without payment and gets `402 Payment Required`.
   The `PAYMENT-REQUIRED` header is base64 JSON with the price, network, asset and `payTo` address.
2. The script checks the terms: exact USDC on Base mainnet, Lookproof's own `payTo` (or one on your `PAYTO_ALLOWLIST`), at most the advertised $0.08, and no `paymentFlow` other than `authorization`. Anything else is refused before signing, in the dry run as well.
3. With `--pay`, the script reserves the call in its journal (`X402_PENDING_FILE`). If an earlier payment's outcome is still unknown, it stops here without signing.
4. The x402 client signs a USDC transfer authorization (EIP-3009) for exactly the amount, to exactly the `payTo` it showed, and the script writes the signed authorization to the journal before it is sent. A payment policy refuses to sign if the second 402 differs from what was shown.
5. The script sends the request again with the signed payment in the `PAYMENT-SIGNATURE` header.
6. Lookproof runs the check, a facilitator (Coinbase CDP) settles the payment on Base, and the API returns `200` with the result.
   The `PAYMENT-RESPONSE` header contains the transaction hash, and the journal entry is removed. A failed check (`503`) is not settled.

If the response is lost after the payment was signed (a timeout, a crash), the outcome is unknown: the entry stays in the journal and the script signs nothing new. Once the authorization has expired (`validBefore`, a few minutes), the next run asks the USDC contract on Base (`authorizationState`) whether it was used. Paid: a retry of the same call pays nothing and says so; not paid: it can never be paid, and the next run pays as usual. If Lookproof's API declares the `payment-identifier` extension, the retry carries the same id, so the API can deduplicate as well.

All 49 endpoints and their prices: [`../docs/endpoints.md`](../docs/endpoints.md).
