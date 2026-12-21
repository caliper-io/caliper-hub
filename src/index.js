/**
 * caliper-hub: Pay-per-call x402 v2 APIs + Hosted Streamable HTTP MCP endpoint.
 */

import { enforceX402, buildActiveAccepts } from "./x402.js";
import * as H from "./handlers.js";

const ROUTES = [
  {
    path: "/v1/dns/rdap",
    opId: "dnsRdap",
    summary: "RDAP domain registration, registrar, expiry, nameservers, and DNSSEC status",
    tags: ["DNS", "Domains"],
    amountAtomic: "1000",
    priceUsd: "0.001000",
    params: [{ name: "domain", required: true, desc: "Public domain (e.g. example.com)", example: "example.com" }],
    handler: H.handleDnsRdap,
  },
  {
    path: "/v1/dns/records",
    opId: "dnsRecords",
    summary: "Public DNS-over-HTTPS record lookup (A, AAAA, MX, TXT, NS, CAA, CNAME, SOA)",
    tags: ["DNS"],
    amountAtomic: "1000",
    priceUsd: "0.001000",
    params: [
      { name: "domain", required: true, desc: "Public domain", example: "cloudflare.com" },
      { name: "type", required: false, desc: "DNS record type", example: "TXT" },
    ],
    handler: H.handleDnsRecords,
  },
  {
    path: "/v1/dns/email-auth",
    opId: "dnsEmailAuth",
    summary: "Domain email authentication audit (SPF, DMARC policy, MX, CAA, BIMI, score)",
    tags: ["DNS", "Security", "Email"],
    amountAtomic: "2000",
    priceUsd: "0.002000",
    params: [{ name: "domain", required: true, desc: "Public domain", example: "stripe.com" }],
    handler: H.handleDnsEmailAuth,
  },
  {
    path: "/v1/web/headers",
    opId: "webHeaders",
    summary: "HTTP security headers audit (HSTS, CSP, XFO, Referrer-Policy, Permissions-Policy) and grade",
    tags: ["Web", "Security"],
    amountAtomic: "2000",
    priceUsd: "0.002000",
    params: [{ name: "url", required: true, desc: "Public HTTPS URL", example: "https://example.com" }],
    handler: H.handleWebHeaders,
  },
  {
    path: "/v1/web/markdown",
    opId: "webMarkdown",
    summary: "Convert any public web page to clean agent-ready Markdown with metadata, word count, and SHA-256 hash",
    tags: ["Web", "Scraping", "Markdown"],
    amountAtomic: "1000",
    priceUsd: "0.001000",
    params: [{ name: "url", required: true, desc: "Public webpage URL", example: "https://example.com" }],
    handler: H.handleWebMarkdown,
  },
  {
    path: "/v1/web/seo",
    opId: "webSeo",
    summary: "SEO and metadata audit (title, description, headings, canonical, OpenGraph, JSON-LD)",
    tags: ["Web", "SEO"],
    amountAtomic: "2000",
    priceUsd: "0.002000",
    params: [{ name: "url", required: true, desc: "Public webpage URL", example: "https://example.com" }],
    handler: H.handleWebSeo,
  },
  {
    path: "/v1/web/sitemap",
    opId: "webSitemap",
    summary: "Parse robots.txt AI crawler rules, llms.txt presence, and sitemap.xml URLs",
    tags: ["Web", "SEO"],
    amountAtomic: "2000",
    priceUsd: "0.002000",
    params: [{ name: "domain", required: true, desc: "Public domain", example: "cloudflare.com" }],
    handler: H.handleWebSitemap,
  },
  {
    path: "/v1/web/links",
    opId: "webLinks",
    summary: "Extract and classify internal and external links from a public web page",
    tags: ["Web", "SEO"],
    amountAtomic: "2000",
    priceUsd: "0.002000",
    params: [{ name: "url", required: true, desc: "Public webpage URL", example: "https://example.com" }],
    handler: H.handleWebLinks,
  },
  {
    path: "/v1/web/tech",
    opId: "webTech",
    summary: "Passive technology stack and CDN/framework detection from HTTP headers and HTML",
    tags: ["Web", "Enrichment"],
    amountAtomic: "2000",
    priceUsd: "0.002000",
    params: [{ name: "url", required: true, desc: "Public webpage URL", example: "https://vercel.com" }],
    handler: H.handleWebTech,
  },
  {
    path: "/v1/verify/email-domain",
    opId: "verifyEmailDomain",
    summary: "DNS-only email deliverability pre-check (syntax, disposable, role, MX, SPF, DMARC)",
    tags: ["Verification", "Email"],
    amountAtomic: "1000",
    priceUsd: "0.001000",
    params: [
      { name: "email", required: false, desc: "Email address to check", example: "hello@stripe.com" },
      { name: "domain", required: false, desc: "Or domain directly", example: "stripe.com" },
    ],
    handler: H.handleVerifyEmailDomain,
  },
  {
    path: "/v1/verify/iban",
    opId: "verifyIban",
    summary: "ISO 13616 IBAN MOD-97 checksum, country length, and BBAN parser",
    tags: ["Verification", "Compliance", "Finance"],
    amountAtomic: "1000",
    priceUsd: "0.001000",
    params: [{ name: "iban", required: true, desc: "IBAN string", example: "DE89370400440532013000" }],
    handler: H.handleVerifyIban,
  },
  {
    path: "/v1/verify/lei",
    opId: "verifyLei",
    summary: "Official GLEIF Legal Entity Identifier lookup (legal name, jurisdiction, status, address)",
    tags: ["Verification", "Compliance", "Finance"],
    amountAtomic: "2000",
    priceUsd: "0.002000",
    params: [{ name: "lei", required: true, desc: "20-character LEI code", example: "HWUPKR0MPOU8FGXBT394" }],
    handler: H.handleVerifyLei,
  },
  {
    path: "/v1/verify/eu-vat",
    opId: "verifyEuVat",
    summary: "Official European Commission VIES EU VAT number verification",
    tags: ["Verification", "Compliance", "Tax"],
    amountAtomic: "2000",
    priceUsd: "0.002000",
    params: [
      { name: "country", required: true, desc: "2-letter EU member state code", example: "IE" },
      { name: "number", required: true, desc: "VAT number without country prefix", example: "6388047V" },
    ],
    handler: H.handleVerifyEuVat,
  },
  {
    path: "/v1/finance/fx",
    opId: "financeFx",
    summary: "Official ECB reference foreign-exchange rates (latest or historical YYYY-MM-DD)",
    tags: ["Finance", "FX"],
    amountAtomic: "1000",
    priceUsd: "0.001000",
    params: [
      { name: "base", required: false, desc: "Base ISO currency", example: "USD" },
      { name: "to", required: false, desc: "Comma-separated target currencies", example: "EUR,GBP,JPY" },
      { name: "date", required: false, desc: "Optional YYYY-MM-DD historical date", example: "2026-01-15" },
    ],
    handler: H.handleFinanceFx,
  },
  {
    path: "/v1/finance/sec/company",
    opId: "secCompany",
    summary: "SEC EDGAR public company profile and recent filings (10-K, 10-Q, 8-K, Form 4)",
    tags: ["Finance", "SEC"],
    amountAtomic: "3000",
    priceUsd: "0.003000",
    params: [
      { name: "ticker", required: true, desc: "US stock ticker", example: "AAPL" },
      { name: "form", required: false, desc: "Optional form filter", example: "8-K" },
      { name: "limit", required: false, desc: "Max filings (1-30)", example: "10" },
    ],
    handler: H.handleSecCompany,
  },
  {
    path: "/v1/finance/sec/facts",
    opId: "secFacts",
    summary: "5-year annual US-GAAP financial summary extracted from SEC XBRL",
    tags: ["Finance", "SEC"],
    amountAtomic: "3000",
    priceUsd: "0.003000",
    params: [{ name: "ticker", required: true, desc: "US stock ticker", example: "NVDA" }],
    handler: H.handleSecFacts,
  },
  {
    path: "/v1/crypto/defi/protocol",
    opId: "defiProtocol",
    summary: "DeFiLlama protocol TVL, per-chain breakdown, category, and audit count",
    tags: ["Crypto", "DeFi"],
    amountAtomic: "2000",
    priceUsd: "0.002000",
    params: [{ name: "slug", required: true, desc: "DeFiLlama protocol slug", example: "aave" }],
    handler: H.handleDefiProtocol,
  },
  {
    path: "/v1/crypto/defi/yields",
    opId: "defiYields",
    summary: "Top DeFiLlama yield pools filtered by chain, stablecoin flag, and minimum TVL",
    tags: ["Crypto", "DeFi"],
    amountAtomic: "3000",
    priceUsd: "0.003000",
    params: [
      { name: "chain", required: false, desc: "Chain filter (e.g. Base, Ethereum)", example: "Base" },
      { name: "stablecoin", required: false, desc: "Set true for stablecoin pools only", example: "true" },
      { name: "limit", required: false, desc: "Max pools (1-40)", example: "10" },
    ],
    handler: H.handleDefiYields,
  },
  {
    path: "/v1/crypto/token/price",
    opId: "cryptoTokenPrice",
    summary: "Real-time on-chain token price, symbol, decimals, and confidence via DeFiLlama",
    tags: ["Crypto", "Prices"],
    amountAtomic: "1000",
    priceUsd: "0.001000",
    params: [
      { name: "chain", required: false, desc: "Chain prefix (base, ethereum, arbitrum, solana)", example: "base" },
      { name: "address", required: true, desc: "Token contract address", example: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
    ],
    handler: H.handleCryptoTokenPrice,
  },
  {
    path: "/v1/crypto/contract/verified",
    opId: "contractVerified",
    summary: "Sourcify smart contract verification status and match metadata across EVM chains",
    tags: ["Crypto", "Security"],
    amountAtomic: "2000",
    priceUsd: "0.002000",
    params: [
      { name: "chainId", required: false, desc: "EVM chain ID (8453=Base, 1=Ethereum)", example: "8453" },
      { name: "address", required: true, desc: "Contract address", example: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
    ],
    handler: H.handleContractVerified,
  },
  {
    path: "/v1/security/pkg",
    opId: "securityPkg",
    summary: "Open-source package CVE (OSV), license, deprecation, and risk score (npm, PyPI, crates)",
    tags: ["Security", "Dependencies"],
    amountAtomic: "2000",
    priceUsd: "0.002000",
    params: [
      { name: "ecosystem", required: true, desc: "npm, pypi, or crates", example: "npm" },
      { name: "name", required: true, desc: "Package name", example: "lodash" },
      { name: "version", required: false, desc: "Optional package version", example: "4.17.21" },
    ],
    handler: H.handleSecurityPkg,
  },
  {
    path: "/v1/news/hackernews",
    opId: "newsHackerNews",
    summary: "Structured Hacker News front-page stories or keyword search for AI agents",
    tags: ["News", "Research"],
    amountAtomic: "2000",
    priceUsd: "0.002000",
    params: [
      { name: "q", required: false, desc: "Optional search query", example: "x402" },
      { name: "limit", required: false, desc: "Max stories (1-30)", example: "10" },
    ],
    handler: H.handleHackerNews,
  },
  {
    path: "/v1/science/arxiv",
    opId: "scienceArxiv",
    summary: "Structured arXiv research paper search sorted by newest submission date",
    tags: ["Science", "Research"],
    amountAtomic: "2000",
    priceUsd: "0.002000",
    params: [
      { name: "q", required: true, desc: "Search query", example: "agentic commerce" },
      { name: "limit", required: false, desc: "Max papers (1-25)", example: "10" },
    ],
    handler: H.handleArxiv,
  },
  {
    path: "/v1/gov/fda-recalls",
    opId: "govFdaRecalls",
    summary: "Official US FDA food, drug, and medical device enforcement recalls",
    tags: ["Compliance", "Government"],
    amountAtomic: "2000",
    priceUsd: "0.002000",
    params: [
      { name: "type", required: false, desc: "food, drug, or device", example: "food" },
      { name: "q", required: false, desc: "Optional search term", example: "allergen" },
      { name: "limit", required: false, desc: "Max recalls (1-25)", example: "10" },
    ],
    handler: H.handleFdaRecalls,
  },
  {
    path: "/v1/geo/ip",
    opId: "geoIp",
    summary: "Public IPv4 network ownership, CIDR range, RIR handle, and country via ARIN RDAP",
    tags: ["Network", "Security"],
    amountAtomic: "1000",
    priceUsd: "0.001000",
    params: [{ name: "ip", required: true, desc: "Public IPv4 address", example: "1.1.1.1" }],
    handler: H.handleGeoIp,
  },
  {
    path: "/v1/web/tables",
    opId: "webTables",
    summary: "Extract structured HTML tables (headers and JSON rows) from any public webpage",
    tags: ["Web", "Scraping", "Tables"],
    amountAtomic: "1000",
    priceUsd: "0.001000",
    params: [{ name: "url", required: true, desc: "Public webpage URL", example: "https://en.wikipedia.org/wiki/List_of_HTTP_status_codes" }],
    handler: H.handleWebTables,
  },
  {
    path: "/v1/crypto/evm/gas",
    opId: "evmGas",
    summary: "Block-cited EIP-1559 base fee and 10th/50th/90th/99th priority-fee percentiles (Base, Ethereum, Arbitrum, Optimism)",
    tags: ["Crypto", "Gas", "EVM"],
    amountAtomic: "1000",
    priceUsd: "0.001000",
    params: [{ name: "chain", required: false, desc: "base, ethereum, arbitrum, or optimism", example: "base" }],
    handler: H.handleEvmGas,
  },
  {
    path: "/v1/crypto/dex/token",
    opId: "dexToken",
    summary: "Live DexScreener token pair liquidity, 24h volume, FDV, price change, and pools",
    tags: ["Crypto", "DeFi", "DEX"],
    amountAtomic: "2000",
    priceUsd: "0.002000",
    params: [{ name: "address", required: true, desc: "Token contract address", example: "0x4200000000000000000000000000000000000006" }],
    handler: H.handleDexToken,
  },
  {
    path: "/v1/crypto/evm/decode",
    opId: "evmDecode",
    summary: "Decode 4-byte EVM function selectors and calldata signatures via OpenChain",
    tags: ["Crypto", "EVM", "Security"],
    amountAtomic: "1000",
    priceUsd: "0.001000",
    params: [{ name: "selector", required: true, desc: "4-byte hex selector or full calldata", example: "0xa9059cbb" }],
    handler: H.handleEvmDecode,
  },
  {
    path: "/v1/x402/preflight",
    opId: "x402Preflight",
    summary: "Passive x402 pre-payment safety preflight validator (402 headers, accepts, payTo, atomic units)",
    tags: ["x402", "Security", "Verification"],
    amountAtomic: "1000",
    priceUsd: "0.001000",
    params: [{ name: "url", required: true, desc: "Target x402 endpoint URL", example: "https://edgar-lens.caliper-io.workers.dev/v1/company/AAPL" }],
    handler: H.handleX402Preflight,
  },
  {
    path: "/v1/x402/receipt",
    opId: "x402Receipt",
    summary: "Block-cited Base Mainnet USDC Transfer settlement receipt verifier by tx hash",
    tags: ["x402", "Crypto", "Verification"],
    amountAtomic: "1000",
    priceUsd: "0.001000",
    params: [{ name: "tx", required: true, desc: "Base Mainnet 0x transaction hash", example: "0x0000000000000000000000000000000000000000000000000000000000000000" }],
    handler: H.handleX402Receipt,
  },
  {
    path: "/v1/agent/site-audit",
    opId: "agentSiteAudit",
    summary: "Complete 6-in-1 website security headers, SEO, tech stack, SPF/DMARC email auth, RDAP, and robots/llms.txt audit report",
    tags: ["Agent", "Security", "SEO", "Verification"],
    amountAtomic: "50000",
    priceUsd: "0.050000",
    params: [{ name: "url", required: true, desc: "Public HTTPS URL to audit", example: "https://cloudflare.com" }],
    handler: H.handleAgentSiteAudit,
  },
  {
    path: "/v1/agent/company-dossier",
    opId: "agentCompanyDossier",
    summary: "Complete SEC EDGAR public company dossier combining entity metadata, latest 15 filings, and 5-year US-GAAP financials",
    tags: ["Agent", "Finance", "SEC"],
    amountAtomic: "50000",
    priceUsd: "0.050000",
    params: [{ name: "ticker", required: true, desc: "US stock ticker", example: "AAPL" }],
    handler: H.handleAgentCompanyDossier,
  },
  {
    path: "/v1/crypto/evm/encode",
    opId: "evmEncode",
    summary: "Deterministic EVM ABI calldata encoder for ERC-20/ERC-4626 presets and custom 4-byte selectors",
    tags: ["Crypto", "EVM", "Tools"],
    amountAtomic: "1000",
    priceUsd: "0.001000",
    params: [
      { name: "fn", required: false, desc: "Preset signature (e.g. transfer(address,uint256), approve(address,uint256))", example: "transfer(address,uint256)" },
      { name: "args", required: true, desc: "JSON array or comma-separated arguments", example: "0xFCA38fBeA44E3724457de7C6CdfD9C2314bd9d55,1000000" },
      { name: "selector", required: false, desc: "Optional custom 4-byte 0x selector (with types)", example: "0xa9059cbb" },
      { name: "types", required: false, desc: "Optional comma-separated static ABI types (address,uint256,bool,bytes32)", example: "address,uint256" },
    ],
    handler: H.handleEvmEncode,
  },
  {
    path: "/v1/weather/forecast",
    opId: "weatherForecast",
    summary: "Current weather and multi-day forecast by city, ZIP/postal code, or lat/lon coordinates",
    tags: ["Weather", "Geo", "Data"],
    amountAtomic: "1000",
    priceUsd: "0.001000",
    params: [
      { name: "city", required: false, desc: "City or place name (e.g. San Francisco)", example: "New York" },
      { name: "zip", required: false, desc: "Postal or ZIP code (e.g. 10001)", example: "10001" },
      { name: "lat", required: false, desc: "Latitude (-90..90)", example: "40.7128" },
      { name: "lon", required: false, desc: "Longitude (-180..180)", example: "-74.0060" },
      { name: "days", required: false, desc: "Forecast days (1-16, default 7)", example: "7" },
    ],
    handler: H.handleWeatherForecast,
  },
];

const ROUTE_MAP = new Map(ROUTES.map((r) => [r.path, r]));

const VERSION = "0.3.0";
const formatUsdc = (atomic) => (Number(atomic) / 1e6).toFixed(6).replace(/0+$/, "").replace(/\.$/, "");
const MIN_ATOMIC = Math.min(...ROUTES.map((r) => Number(r.amountAtomic)));
const MAX_ATOMIC = Math.max(...ROUTES.map((r) => Number(r.amountAtomic)));
const PRICE_MIN_USDC = formatUsdc(MIN_ATOMIC);
const PRICE_MAX_USDC = formatUsdc(MAX_ATOMIC);
const PRICE_RANGE_LABEL = `$${PRICE_MIN_USDC}-$${PRICE_MAX_USDC}`;

function buildOpenApi(origin, env) {
  const paths = {
    "/health": {
      get: {
        operationId: "health",
        security: [],
        summary: "Service health and endpoint count",
        responses: { "200": { description: "Healthy" } },
      },
    },
  };
  for (const r of ROUTES) {
    const networks = buildActiveAccepts(r.amountAtomic, env).map((a) => ({
      network: a.network,
      asset: a.asset,
      amount: a.amount,
      payTo: a.payTo,
    }));
    paths[r.path] = {
      get: {
        operationId: r.opId,
        summary: r.summary,
        tags: r.tags,
        "x-payment-info": {
          price: { mode: "fixed", currency: "USD", amount: r.priceUsd },
          protocols: [
            {
              x402: {
                version: 2,
                scheme: "exact",
                networks,
              },
            },
          ],
        },
        parameters: r.params.map((p) => ({
          name: p.name,
          in: "query",
          required: p.required,
          description: p.desc,
          schema: { type: "string", example: p.example },
        })),
        responses: {
          "200": {
            description: "Structured JSON result",
            content: {
              "application/json": {
                schema: { type: "object", additionalProperties: true },
              },
            },
          },
          "402": { description: "Payment Required (x402 v2 USDC on Base)" },
        },
      },
    };
  }
  return {
    openapi: "3.1.0",
    info: {
      title: "Caliper Hub x402 API",
      version: VERSION,
      description:
        `${ROUTES.length} pay-per-call data, web-to-Markdown, HTML tables, block-cited EVM gas/ABI, DexScreener, x402 preflight/receipt, DNS, compliance, SEC EDGAR, DeFiLlama, OSV, weather, and composite audit APIs for AI agents over x402 v2 (Base Mainnet USDC, ${PRICE_RANGE_LABEL}/call, no API keys). Failed calls are never settled.`,
      "x-guidance":
        "Send GET to any /v1/* route with query parameters. Without payment headers, every paid route returns HTTP 402 with x402 v2 payment requirements in both the PAYMENT-REQUIRED header and JSON body. Sign EIP-3009 USDC authorization on Base (eip155:8453) and retry with PAYMENT-SIGNATURE.",
      contact: { name: "caliper-io", email: "caliper.io@proton.me" },
    },
    servers: [{ url: origin }],
    paths,
  };
}

function buildManifest(origin, env) {
  return {
    version: 1,
    x402Version: 2,
    name: "Caliper Hub",
    description: `${ROUTES.length} pay-per-call x402 v2 APIs on Base Mainnet USDC (${PRICE_RANGE_LABEL}/call). No API keys; failed lookups are not settled.`,
    network: env.X402_NETWORK || "eip155:8453",
    payTo: env.X402_PAY_TO,
    endpoint_count: ROUTES.length,
    price_range_usdc: { min: PRICE_MIN_USDC, max: PRICE_MAX_USDC },
    docs: {
      openapi: `${origin}/openapi.json`,
      llms: `${origin}/llms.txt`,
      mcp: `${origin}/mcp`,
      agent_card: `${origin}/.well-known/agent.json`,
    },
    endpoints: ROUTES.map((r) => ({
      method: "GET",
      url: `${origin}${r.path}`,
      price_usdc: formatUsdc(r.amountAtomic),
      tags: r.tags,
      description: r.summary,
    })),
  };
}

function buildAgentCard(origin) {
  return {
    name: "Caliper Hub",
    description: "Pay-per-call verification, DNS, web-to-Markdown, SEC EDGAR, DeFiLlama, OSV security, and compliance tools over x402 on Base and Solana.",
    url: origin,
    version: VERSION,
    capabilities: {
      streaming: false,
      pushNotifications: false,
      extensions: [
        {
          uri: "https://github.com/google-a2a/a2a-x402/v0.1",
          description: "x402 USDC payment support on Base, Solana, Arbitrum, and Polygon",
          required: true,
        },
      ],
    },
    defaultInputModes: ["application/json"],
    defaultOutputModes: ["application/json"],
    skills: ROUTES.map((r) => ({
      id: r.opId,
      name: r.opId,
      description: `${r.summary} ($${(Number(r.amountAtomic) / 1e6).toFixed(3)} USDC via x402 GET ${origin}${r.path})`,
      tags: r.tags,
    })),
  };
}

async function handleMcp(request, origin, env) {
  let body;
  try {
    body = await request.json();
  } catch {
    return H.jsonResp({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }, 400);
  }
  const { id = null, method, params = {} } = body || {};
  if (method === "initialize") {
    return H.jsonResp({
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2025-03-26",
        capabilities: { tools: {} },
        serverInfo: { name: "caliper-hub", version: VERSION },
      },
    });
  }
  if (method === "notifications/initialized") {
    return new Response(null, { status: 202, headers: { "Access-Control-Allow-Origin": "*" } });
  }
  if (method === "tools/list") {
    const roHints = { readOnlyHint: true, idempotentHint: true, destructiveHint: false, openWorldHint: true };
    return H.jsonResp({
      jsonrpc: "2.0",
      id,
      result: {
        tools: [
          ...ROUTES.map((r) => ({
            name: r.opId,
            description: `${r.summary} (x402 paid: $${(Number(r.amountAtomic) / 1e6).toFixed(3)} USDC on Base/Solana/Arbitrum/Polygon; returns x402 payment details unless PAYMENT-SIGNATURE header is supplied).`,
            annotations: roHints,
            inputSchema: {
              type: "object",
              properties: Object.fromEntries(r.params.map((p) => [p.name, { type: "string", description: p.desc }])),
              required: r.params.filter((p) => p.required).map((p) => p.name),
            },
          })),
          {
            name: "list_x402_endpoints",
            description: `List all ${ROUTES.length} Caliper Hub x402 Base/Solana/Arbitrum/Polygon endpoints (${PRICE_RANGE_LABEL} USDC) with live prices and parameters (free).`,
            annotations: { readOnlyHint: true, idempotentHint: true, destructiveHint: false, openWorldHint: false },
            inputSchema: { type: "object", properties: { tag: { type: "string", description: "Optional tag filter" } } },
          },
        ],
      },
    });
  }
  if (method === "tools/call") {
    const toolName = params?.name;
    const args = params?.arguments || {};
    if (toolName === "list_x402_endpoints") {
      const tag = String(args.tag || "").toLowerCase();
      const items = ROUTES.filter((r) => !tag || r.tags.some((t) => t.toLowerCase().includes(tag))).map((r) => ({
        tool: r.opId,
        url: `${origin}${r.path}`,
        price_usdc: r.priceUsd,
        summary: r.summary,
        params: r.params,
      }));
      return H.jsonResp({
        jsonrpc: "2.0",
        id,
        result: { content: [{ type: "text", text: JSON.stringify({ network: env.X402_NETWORK, payTo: env.X402_PAY_TO, endpoints: items }, null, 2) }] },
      });
    }
    const route = ROUTES.find((r) => r.opId === toolName);
    if (!route) {
      return H.jsonResp({ jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${toolName}` } }, 200);
    }
    const qs = new URLSearchParams();
    for (const [k, v] of Object.entries(args)) {
      if (v !== undefined && v !== null && String(v) !== "") qs.set(k, String(v));
    }
    const targetUrl = `${origin}${route.path}${qs.toString() ? "?" + qs.toString() : ""}`;
    const proxyHeaders = new Headers();
    const metaPayment = params?._meta?.["x402/payment"] ?? body?._meta?.["x402/payment"];
    const sig = request.headers.get("PAYMENT-SIGNATURE") || request.headers.get("X-PAYMENT");
    if (sig) {
      proxyHeaders.set("PAYMENT-SIGNATURE", sig);
    } else if (metaPayment !== undefined && metaPayment !== null) {
      if (typeof metaPayment === "string") {
        proxyHeaders.set("PAYMENT-SIGNATURE", metaPayment);
      } else {
        const bytes = new TextEncoder().encode(JSON.stringify(metaPayment));
        let bin = "";
        for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
        proxyHeaders.set("PAYMENT-SIGNATURE", btoa(bin));
      }
    }
    const subReq = new Request(targetUrl, { method: "GET", headers: proxyHeaders });
    const res = await enforceX402(
      subReq,
      env,
      { description: route.summary, amountAtomic: route.amountAtomic, serviceName: "Caliper Hub", tags: route.tags },
      () => route.handler(qs)
    );
    const txt = await res.text();
    let parsed = null;
    try {
      parsed = JSON.parse(txt);
    } catch {
      parsed = null;
    }
    const resultMeta = {};
    if (res.status === 402 && parsed && typeof parsed === "object") {
      resultMeta["x402/error"] = parsed;
    }
    const payRespHeader = res.headers.get("PAYMENT-RESPONSE");
    if (payRespHeader) {
      try {
        const bin = atob(payRespHeader.trim());
        const bytes = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
        resultMeta["x402/payment-response"] = JSON.parse(new TextDecoder().decode(bytes));
      } catch {
        // ignore malformed header
      }
    }
    return H.jsonResp({
      jsonrpc: "2.0",
      id,
      result: {
        isError: res.status >= 400,
        content: [{ type: "text", text: txt }],
        ...(res.status === 402 && parsed && typeof parsed === "object" ? { structuredContent: parsed } : {}),
        ...(Object.keys(resultMeta).length > 0 ? { _meta: resultMeta } : {}),
      },
    });
  }
  return H.jsonResp({ jsonrpc: "2.0", id, error: { code: -32601, message: "Method not found" } }, 200);
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
          "Access-Control-Allow-Headers": "PAYMENT-SIGNATURE, X-PAYMENT, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version",
          "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE",
        },
      });
    }

    const url = new URL(request.url);
    const { pathname, origin } = url;

    if (pathname === "/mcp" && request.method === "POST") {
      return handleMcp(request, origin, env);
    }
    if (pathname === "/mcp" && request.method === "GET") {
      const accept = (request.headers.get("Accept") || "").toLowerCase();
      if (accept.includes("text/event-stream") && !accept.includes("application/json") && !accept.includes("*/*")) {
        return new Response(
          JSON.stringify({
            error: "sse_not_supported",
            message: "Send MCP JSON-RPC 2.0 requests via POST /mcp; server-initiated SSE streams are not offered.",
          }),
          {
            status: 405,
            headers: {
              "Content-Type": "application/json; charset=utf-8",
              Allow: "GET, POST, OPTIONS",
              "Access-Control-Allow-Origin": "*",
            },
          }
        );
      }
      return H.jsonResp({
        name: "caliper-hub",
        version: VERSION,
        protocolVersion: "2025-03-26",
        transport: "streamable-http",
        endpoint: `${origin}/mcp`,
        capabilities: { tools: {} },
        serverInfo: { name: "caliper-hub", version: VERSION },
        paid_endpoints: ROUTES.length,
        tools_count: ROUTES.length + 1,
        price_range_usdc: { min: PRICE_MIN_USDC, max: PRICE_MAX_USDC },
        usage: "Send MCP JSON-RPC 2.0 requests via POST /mcp (initialize, notifications/initialized, tools/list, tools/call).",
        docs: `${origin}/openapi.json`,
      });
    }
    if (pathname === "/icon.svg" && request.method === "GET") {
      const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#0f172a"/><path d="M16 44V20h32v6H22v18h-6zm14-10h18v10h-6v-4H30v-6z" fill="#38bdf8"/><circle cx="45" cy="41" r="4" fill="#22c55e"/></svg>`;
      return new Response(svg, { status: 200, headers: { "Content-Type": "image/svg+xml", "Cache-Control": "public, max-age=86400", "Access-Control-Allow-Origin": "*" } });
    }
    if (pathname === "/docs" && request.method === "GET") {
      const rows = ROUTES.map(
        (r) => `<tr><td><code>${r.path}</code></td><td>$${r.priceUsd}</td><td>${r.summary}</td></tr>`
      ).join("");
      const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Caliper Hub — Remote MCP &amp; x402 API</title>
<style>body{font-family:system-ui,-apple-system,sans-serif;max-width:920px;margin:2rem auto;padding:0 1rem;color:#0f172a;line-height:1.5}code{background:#f1f5f9;padding:.15rem .35rem;border-radius:4px}table{width:100%;border-collapse:collapse;margin-top:1rem}th,td{border-bottom:1px solid #e2e8f0;padding:.5rem;text-align:left;font-size:.92rem}a{color:#0284c7}</style>
</head>
<body>
<h1>Caliper Hub</h1>
<p>Remote Streamable HTTP MCP server and x402 v2 pay-per-call API (${ROUTES.length} read-only tools across Base, Solana, Arbitrum, and Polygon USDC).</p>
<p>
  <a href="https://glama.ai/mcp/connectors/io.github.caliper-io/caliper-hub">
    <img src="https://glama.ai/mcp/connectors/io.github.caliper-io/caliper-hub/badges/score.svg" alt="Caliper Hub MCP connector on Glama" />
  </a>
</p>
<ul>
  <li>Remote MCP endpoint: <code>${origin}/mcp</code></li>
  <li>Glama Connector: <a href="https://glama.ai/mcp/connectors/io.github.caliper-io/caliper-hub">https://glama.ai/mcp/connectors/io.github.caliper-io/caliper-hub</a></li>
  <li>OpenAPI spec: <a href="${origin}/openapi.json">${origin}/openapi.json</a></li>
  <li>x402 manifest: <a href="${origin}/.well-known/x402.json">${origin}/.well-known/x402.json</a></li>
  <li>Source repository: <a href="https://github.com/caliper-io/caliper-hub">https://github.com/caliper-io/caliper-hub</a></li>
</ul>
<h2>Endpoints</h2>
<table><thead><tr><th>Path</th><th>USDC</th><th>Description</th></tr></thead><tbody>${rows}</tbody></table>
</body>
</html>`;
      return new Response(html, {
        status: 200,
        headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "public, max-age=300", "Access-Control-Allow-Origin": "*" },
      });
    }
    if (request.method !== "GET" && request.method !== "POST") {
      return H.jsonResp({ error: "method_not_allowed" }, 405);
    }

    if (pathname === "/health") {
      return H.jsonResp({
        ok: true,
        service: "caliper-hub",
        version: VERSION,
        network: env.X402_NETWORK || "eip155:8453",
        endpoints: ROUTES.length,
        price_range_usdc: { min: PRICE_MIN_USDC, max: PRICE_MAX_USDC },
        mcp_endpoint: `${origin}/mcp`,
      });
    }
    if (pathname === "/openapi.json") {
      return H.jsonResp(buildOpenApi(origin, env));
    }
    if (pathname === "/" || pathname === "/.well-known/x402" || pathname === "/.well-known/x402.json") {
      return H.jsonResp(buildManifest(origin, env));
    }
    if (pathname === "/.well-known/agent.json" || pathname === "/.well-known/agent-card.json") {
      return H.jsonResp(buildAgentCard(origin));
    }
    if (pathname === "/v1/agent/site-audit/sample") {
      return H.jsonResp({
        sample: true,
        paid_route: `${origin}/v1/agent/site-audit?url=https://cloudflare.com`,
        price_usdc: "0.05",
        target_url: "https://cloudflare.com/",
        domain: "cloudflare.com",
        overall_score: 98,
        http_security: { status: 200, grade: "A", score: 100 },
        seo: { meta: { title: "Connect, protect, and build everywhere | Cloudflare" }, issues: [] },
        tech_stack: { detected: [{ name: "Cloudflare", category: "CDN/Edge" }] },
        email_auth: { email_security_score: 95, dmarc_policy: "reject" },
        agent_readiness: { robots_txt_present: true, llms_txt_present: true },
        rdap: { registrar: "Cloudflare, Inc.", dnssec_signed: true },
      });
    }
    if (pathname === "/.well-known/api-catalog") {
      return H.jsonResp(
        {
          linkset: [
            {
              anchor: origin,
              "service-desc": [{ href: `${origin}/openapi.json`, type: "application/openapi+json" }],
              status: [{ href: `${origin}/health`, type: "application/json" }],
            },
          ],
        },
        200,
        { "Content-Type": "application/linkset+json; charset=utf-8" }
      );
    }
    if (pathname === "/llms.txt") {
      const lines = [
        "# Caliper Hub x402 API",
        "",
        `${ROUTES.length} pay-per-call x402 v2 APIs across Base, Solana, Arbitrum, and Polygon USDC (${PRICE_RANGE_LABEL}/call, no API keys).`,
        `Docs: ${origin}/docs`,
        `OpenAPI: ${origin}/openapi.json`,
        `Remote MCP (Streamable HTTP): ${origin}/mcp`,
        `Glama Connector: https://glama.ai/mcp/connectors/io.github.caliper-io/caliper-hub`,
        "",
        "## Paid Endpoints",
        ...ROUTES.map((r) => `- GET ${origin}${r.path} ($${r.priceUsd} USDC): ${r.summary}`),
        "",
        "Invalid inputs or upstream errors return 4xx/5xx without settling payment.",
      ];
      return new Response(lines.join("\n") + "\n", {
        status: 200,
        headers: { "Content-Type": "text/plain; charset=utf-8", "Access-Control-Allow-Origin": "*" },
      });
    }

    const route = ROUTE_MAP.get(pathname);
    if (route) {
      let mergedParams = url.searchParams;
      if (request.method === "POST") {
        mergedParams = new URLSearchParams(url.searchParams);
        try {
          const jsonBody = await request.clone().json();
          if (jsonBody && typeof jsonBody === "object") {
            for (const [k, v] of Object.entries(jsonBody)) {
              if (v !== undefined && v !== null) {
                mergedParams.set(k, typeof v === "object" ? JSON.stringify(v) : String(v));
              }
            }
          }
        } catch {
          // Ignore non-JSON body on unpaid 402 probe
        }
      }
      return enforceX402(
        request,
        env,
        {
          description: route.summary,
          amountAtomic: route.amountAtomic,
          serviceName: "Caliper Hub",
          tags: route.tags,
        },
        () => route.handler(mergedParams)
      );
    }

    return H.jsonResp({ error: "not_found", docs: `${origin}/openapi.json` }, 404);
  },
};
