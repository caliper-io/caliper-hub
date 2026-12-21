# caliper-hub

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-caliper-io-caliper-hub-8143e1a4/badge.svg)](https://www.tensorblock.co/mcp/servers/github-caliper-io-caliper-hub-8143e1a4)

35 pay-per-call data, verification, web, finance, security, crypto, weather, agent-audit, and x402 endpoints over x402 v2 on Base Mainnet (`eip155:8453`, USDC, no API keys). Failed upstream or invalid-input requests are never settled.

## Discovery

- OpenAPI 3.1: `https://caliper-hub.caliper-io.workers.dev/openapi.json`
- x402 Manifest: `https://caliper-hub.caliper-io.workers.dev/.well-known/x402.json`
- Agent Card: `https://caliper-hub.caliper-io.workers.dev/.well-known/agent.json`
- Remote MCP (Streamable HTTP): `https://caliper-hub.caliper-io.workers.dev/mcp`
- LLM Guide: `https://caliper-hub.caliper-io.workers.dev/llms.txt`

## Endpoint Groups ($0.001–$0.05 USDC)

- **DNS & Network**: `/v1/dns/rdap`, `/v1/dns/records`, `/v1/dns/email-auth`, `/v1/geo/ip`, `/v1/weather/forecast`
- **Web & Extraction**: `/v1/web/markdown`, `/v1/web/tables`, `/v1/web/headers`, `/v1/web/seo`, `/v1/web/sitemap`, `/v1/web/links`, `/v1/web/tech`
- **Compliance & Verification**: `/v1/verify/email-domain`, `/v1/verify/iban`, `/v1/verify/lei`, `/v1/verify/eu-vat`
- **Finance & Gov**: `/v1/finance/fx`, `/v1/finance/sec/company`, `/v1/finance/sec/facts`, `/v1/gov/fda-recalls`
- **Crypto, EVM & x402**: `/v1/crypto/evm/gas`, `/v1/crypto/evm/encode`, `/v1/crypto/dex/token`, `/v1/crypto/evm/decode`, `/v1/crypto/defi/protocol`, `/v1/crypto/defi/yields`, `/v1/crypto/token/price`, `/v1/crypto/contract/verified`, `/v1/x402/preflight`, `/v1/x402/receipt`
- **Security, News & Research**: `/v1/security/pkg`, `/v1/news/hackernews`, `/v1/science/arxiv`
- **Composite Agent Audits ($0.05 USDC)**: `/v1/agent/site-audit`, `/v1/agent/company-dossier`

## License

MIT. Public-domain and open upstream data provided as-is without warranty; not financial or legal advice.
