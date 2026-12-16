# Changelog

## 0.4.2 (2026-12-16)

- `dkim_discover` says it tries 34 common selectors, not 31: the API added `ctct1`, `ctct2` (Constant Contact) and `cm` (Campaign Monitor) on 2026-12-13. Same text as the hosted server.

## 0.4.1 (2026-12-12)

- A 402 with an `assetTransferMethod` other than `eip3009`, or a `maxTimeoutSeconds` outside 1..300, is refused before signing.

## 0.4.0 (2026-12-04)

- New tool `email_headers` ($0.002 or 1 credit, `POST /v1/mail/header-parse`): "Use when the user pastes email headers and asks why a message failed SPF, DKIM or DMARC, went to spam or arrived late. Returns the Received hops with delays, the verdicts, domains and alignment. Offline; addresses masked. Ex: 'Why did this email fail DMARC?'." The same text as the hosted server (`api.lookproof.dev/mcp`). The pasted headers are sent only to Lookproof, never logged, and kept in the payment journal only as a hash. The server now has 24 tools.
- README and registry text (`server.json` description) name the free hosted trial first: `https://api.lookproof.dev/mcp` works without any key (a few calls a day, single checks), then the free API key (250 credits a month); x402 is optional.
- The dry-run note also points to the hosted server's free trial without a key.
- `--check` sends a matching sample body for every POST tool.
- The endpoint list (`docs/endpoints.md`) is regenerated from the live API: 49 paid endpoints.

## 0.3.0 (2026-12-02)

Payment safety (x402 mode; API-key mode is unchanged):

- Only Lookproof's own receiving address (`0x5bE2bE9f95549A2D69951d24A2B3901D1df1Bc05`) is paid by default. Before, an unset `PAYTO_ALLOWLIST` meant any `payTo` the 402 named. `PAYTO_ALLOWLIST` now replaces the built-in address, and set but empty pays no one.
- Every payment is capped at the price in the tool's description, also inside the x402 client (spend control and payment policy), and only exact USDC on Base (`eip155:8453`) is signed. A 402 with `paymentFlow` other than `authorization` (such as `upfront`, which settles before the data is sent) is refused before signing.
- No double payment: every signed authorization is written to a journal (`X402_PENDING_FILE`, default `~/.local/state/lookproof-mcp/pending-payments.json`) before it is sent and removed once the API confirms it. A payment with an unknown outcome (timeout, lost response) blocks new payments, also after a restart, until it has expired and the USDC contract on Base (`BASE_RPC_URL`, default `https://mainnet.base.org`) says whether it was used. A retry of a call that was paid pays nothing, and two identical calls at the same time pay once. A pasted record (`spf_parse`, `dmarc_parse`) is kept in the journal only as a hash.
- If the API declares the `payment-identifier` extension, each payment carries an id that stays the same across attempts at the same call.

## 0.2.1 (2026-11-21)

- Registry and README describe the free API key and the hosted server first: `server.json` has a new title and description ("Free API key or pay-per-call (x402)") and lists the hosted server at `https://api.lookproof.dev/mcp` under `remotes` (Streamable HTTP, optional `Authorization` header). The README's first paragraph names the free key and the hosted server before x402.
- New tool descriptions: each says when to pick the tool, what it returns and gives an example question; overlapping tools name each other (`dmarc` and `spoofable`, `spf` and `spf_flatten`, `mx` and `mail_provider`, `tlsrpt` and `mta_sts`). The same texts as the hosted server (`api.lookproof.dev/mcp`). Tool names, parameters and results are unchanged.
- `mail_check`'s `dkim_selectors` and `dns_lookup`'s `types` have a parameter description with the comma-separated format, which was in the tool description before.

## 0.2.0

- API-key mode: with `LOOKPROOF_API_KEY` set, every tool calls Lookproof with `Authorization: Bearer` and uses the credits of your plan instead of paying with x402. No wallet is needed. Tool descriptions say "Uses your Lookproof credits." and results carry `credits_remaining` and `credits_limit` from the `X-Quota-*` headers.
- `get_spending` reports the plan, the period and the credits used and left (from `GET /v1/usage`) in API-key mode, and gains a `mode` field (`api_key` or `x402`) in both modes.
- The server refuses to start with a `LOOKPROOF_API_KEY` that does not start with `lp_`, or with both `LOOKPROOF_API_KEY` and `X402_PAY=1`.
- The dry-run note names both ways to get data: a free API key or `X402_PAY=1`.
- `Dockerfile` that runs the server as a dry run, with no key, wallet or other secret, for automated checks such as Glama's.
- `server.json`: `websiteUrl` is now https://lookproof.dev/agents, the setup page for MCP clients.
- x402 mode is unchanged.

## 0.1.0

First packaged release as `lookproof-mcp`, runnable with `uvx lookproof-mcp`.

- 23 paid tools plus the free `get_spending`, the same as the `mcp-server/server.py` example it replaces.
- CLI: `--version`, `--check` (compare advertised prices with the live 402 responses, pays nothing) and the default stdio server.
- Requests identify themselves with `User-Agent: lookproof-mcp/<version>`.
