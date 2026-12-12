# Lookproof x402 examples

[![lookproof/x402-examples MCP server](https://glama.ai/mcp/servers/lookproof/x402-examples/badges/score.svg)](https://glama.ai/mcp/servers/lookproof/x402-examples)

[Lookproof](https://lookproof.dev)'s API runs DNS and email security checks (SPF, DKIM, DMARC, MTA-STS, DNSSEC, TLS, HTTP headers and more) for domains. Use it with a [free API key (250 credits a month)](https://lookproof.dev/pricing), from AI agents through the hosted MCP server at `https://api.lookproof.dev/mcp` or the [`lookproof-mcp`](mcp-server/) package, or pay per call in USDC on Base with the [x402 protocol](https://x402.org), with no account: the payment is the credential.

## Start here: free API key

1. Get a [free API key with 250 credits a month](https://lookproof.dev/pricing#api-access). Most checks cost 1 credit; `domain_health` and `site_health` cost 5. No wallet, no crypto.
2. Add the MCP server with the key ([uv](https://docs.astral.sh/uv/)'s `uvx` fetches `lookproof-mcp` from PyPI; nothing to clone):

   ```bash
   claude mcp add lookproof --env LOOKPROOF_API_KEY=lp_live_your_key -- uvx lookproof-mcp
   ```

- **No key yet?** Connect to the hosted server at `https://api.lookproof.dev/mcp` (Streamable HTTP): a free trial of a few calls a day, nothing to install. The same key works there too. Setup: [lookproof.dev/agents](https://lookproof.dev/agents#hosted).
- **Dry run by default.** Without `LOOKPROOF_API_KEY` and without `X402_PAY=1`, the package never charges anything: every tool reports its price and returns no data.
- **Paying per call with x402 is optional.** Set `X402_PAY=1` only if you want to pay in USDC on Base without a key. The wallet is optional and must be a separate one with a few dollars of USDC, never your main wallet.

More setups (Claude Desktop, Docker, settings): [mcp-server/](mcp-server/).

The quickstart and the domain monitor show the optional x402 way: paying per call without a key.

## Examples

| Example | Language | What it does | Cost per run |
|---|---|---|---|
| [quickstart](quickstart/) | Python, TypeScript | One paid call to the domain health check (`/v1/domain/health`) | $0.08 |
| [domain-monitor](domain-monitor/) | Python | Checks a list of domains daily and alerts (stdout, Discord, Telegram, email) when SPF, DKIM, DMARC or MTA-STS changes or gets weaker | $0.08 per domain |
| [mcp-server](mcp-server/) | Python | Lookproof checks as MCP tools for Claude and other AI agents, with a free API key, or paid per call with a session cap. Installs with `uvx lookproof-mcp` | API key: 1-5 credits; x402: $0.002-0.08 per tool call |

All 49 paid endpoints with prices, inputs and example responses: [docs/endpoints.md](docs/endpoints.md). Prices range from $0.002 to $0.08 per call.

## x402 quickstart (optional)

Only if you want to pay per call without a key. You need a separate wallet with a few dollars of USDC on Base mainnet, never your main wallet (see [Security](#security)).

```bash
git clone https://github.com/lookproof/x402-examples.git
cd x402-examples/quickstart/python
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

.venv/bin/python quickstart.py example.com          # dry run: shows the price, pays nothing

install -m 600 /dev/null ~/.lookproof-wallet.key     # a key file only you can read
nano ~/.lookproof-wallet.key                         # paste the wallet's private key, save
export PRIVATE_KEY_FILE=~/.lookproof-wallet.key
.venv/bin/python quickstart.py example.com --pay    # pays $0.08
```

Output of the paid call (the response lines match the live API as of 2026-12-12; values in `<>` vary):

```
Price: $0.080 USDC on eip155:8453, payTo 0x5bE2bE9f95549A2D69951d24A2B3901D1df1Bc05
200 domain.health example.com: status <ok|info|warning|error|unknown>
  <severity> <FINDING_CODE>
  (full response: add --json)
This run cost $0.080 (tx https://basescan.org/tx/0x<transaction-hash>)
```

The TypeScript version and a minimal snippet are in [quickstart/](quickstart/).

## How x402 works

1. You call an endpoint without paying and get `402 Payment Required`, with the price, network and receiving address in the `PAYMENT-REQUIRED` header.
2. Your x402 client signs a USDC transfer authorization (EIP-3009) for exactly that amount.
3. You send the same request again with the signature. Lookproof runs the check, a facilitator settles the payment on Base, and you get `200` with the result and the transaction hash in the `PAYMENT-RESPONSE` header.

Lookproof settles only when it returns a result: a check that fails (`503`) is not charged. The official x402 client libraries ([Python](https://pypi.org/project/x402/), [TypeScript](https://www.npmjs.com/package/@x402/fetch)) do steps 2 and 3 for you.

## Security

- **Use a dedicated wallet with a few dollars of USDC on Base mainnet. Never your main wallet.** The facilitator pays the gas, so the wallet only needs USDC. Lookproof accepts signatures from ordinary wallets (EOA), not smart-contract wallets.
- **Keep the key out of the repository.** Put it in a file only you can read (`chmod 600`) and point `PRIVATE_KEY_FILE` at it, or set `PRIVATE_KEY` in your environment. The examples refuse a key file that other users can read. [.env.example](.env.example) lists every setting with placeholders; `.env` is ignored by git.
- **Dry run by default.** Every example shows what it would pay and stops. It only pays with `--pay` or `X402_PAY=1`, and then it spends real USDC on Base mainnet: Lookproof's API is production only, so there is no testnet path.
- **Lookproof only.** The examples pay only Lookproof's own receiving address, `0x5bE2bE9f95549A2D69951d24A2B3901D1df1Bc05`, only exact USDC on Base (`eip155:8453`) and never with `paymentFlow` `upfront`, an `assetTransferMethod` other than `eip3009` or a `maxTimeoutSeconds` outside 1..300. Anything else is refused before signing (see below).
- **Never more than the advertised price.** Each payment is capped at the documented price of the call ($0.08 for the domain health check; the MCP server: the price in each tool's description) and locked to the amount, asset, network and `payTo` of the 402 response it showed. If the terms change between the quote and the payment, nothing is signed. The domain monitor and the MCP server also have a budget per run or session, `MAX_SPEND_USD` (default $0.10).
- **Never twice for one call.** Every signed payment is written to a small journal file before it is sent and removed once the API confirms it. A payment whose outcome is unknown (a timeout, a lost response, a crash) blocks every new payment until it has expired and the USDC contract on Base says whether it was used; a retry of a call that was paid pays nothing. The domain monitor refuses to start while another run is going.
- **API responses are data.** DNS records, policies and web pages are published by whoever owns the checked domain. The examples compare and display them, and never follow them as instructions. The MCP server tells the agent the same.

### Pinning the receiving address (`PAYTO_ALLOWLIST`)

Every example pays only the addresses on its `payTo` allowlist, which is Lookproof's own receiving address unless you change it. A 402 that names any other address is refused before anything is signed, for example if a proxy, a DNS hijack or a compromised server answers instead of Lookproof. The dry run reports the same refusal.

Lookproof's receiving address is `0x5bE2bE9f95549A2D69951d24A2B3901D1df1Bc05` on Base. You can check it against a source you trust, such as the 402 a dry run prints or earlier payments in your wallet on [basescan.org](https://basescan.org).

`PAYTO_ALLOWLIST` replaces the built-in address (several addresses are comma-separated):

```bash
export PAYTO_ALLOWLIST=0x5bE2bE9f95549A2D69951d24A2B3901D1df1Bc05   # the default, made explicit
export PAYTO_ALLOWLIST=                                             # set but empty: pay no one
```

If Lookproof ever changes its receiving address, the examples stop paying until you add the new one (or update the examples).

## Tests

The tests run every example against a local fake of the API (`tests/fake_lookproof.py`, which also fakes the Base RPC) with a throwaway key. Every other request goes to a dead proxy, so nothing reaches the live API or a chain and no money moves.

```bash
python3 -m venv .venv
.venv/bin/pip install -r tests/requirements.txt
(cd quickstart/typescript && npm install)   # optional, for the TypeScript test
.venv/bin/python -m pytest tests
```

## Links

- Lookproof: [lookproof.dev](https://lookproof.dev)
- API base URL: `https://api.lookproof.dev` (OpenAPI document at [/openapi.json](https://api.lookproof.dev/openapi.json))
- x402 protocol: [x402.org](https://x402.org)

## License

[MIT](LICENSE)
