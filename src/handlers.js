/**
 * Deterministic, SSRF-safe handlers for caliper-hub's 25 pay-per-call endpoints.
 * All upstreams are public-domain or open unauthenticated APIs ($0 upstream cost).
 */

const UA = "caliper-io-hub/0.1 (caliper.io@proton.me)";
const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const BLOCKED_SUFFIXES = [".local", ".localhost", ".internal", ".home", ".arpa", ".lan", ".corp", ".localdomain"];
const DISPOSABLE_DOMAINS = new Set([
  "mailinator.com", "guerrillamail.com", "10minutemail.com", "tempmail.com", "temp-mail.org",
  "yopmail.com", "sharklasers.com", "trashmail.com", "getnada.com", "dispostable.com",
  "throwawaymail.com", "fakeinbox.com", "maildrop.cc", "mintemail.com", "mohmal.com",
  "emailondeck.com", "burnermail.io", "mailnesia.com", "mailcatch.com", "spamgourmet.com",
]);
const ROLE_PREFIXES = new Set([
  "admin", "info", "support", "sales", "contact", "help", "billing", "noreply", "no-reply",
  "postmaster", "webmaster", "abuse", "security", "privacy", "legal", "hr", "jobs", "press",
]);
const IBAN_LENGTHS = {
  AL: 28, AD: 24, AT: 20, AZ: 28, BH: 22, BY: 28, BE: 16, BA: 20, BR: 29, BG: 22,
  CR: 22, HR: 21, CY: 28, CZ: 24, DK: 18, DO: 28, EE: 20, FO: 18, FI: 18, FR: 27,
  GE: 22, DE: 22, GI: 23, GR: 27, GL: 18, GT: 28, HU: 28, IS: 26, IQ: 23, IE: 22,
  IL: 23, IT: 27, JO: 30, KZ: 20, XK: 20, KW: 30, LV: 21, LB: 28, LI: 21, LT: 20,
  LU: 20, MT: 31, MR: 27, MU: 30, MC: 27, MD: 24, ME: 22, NL: 18, MK: 19, NO: 15,
  PK: 24, PS: 29, PL: 28, PT: 25, QA: 29, RO: 24, LC: 32, SM: 27, SA: 24, RS: 22,
  SC: 31, SK: 24, SI: 19, ES: 24, SE: 24, CH: 21, TL: 23, TN: 24, TR: 26, UA: 29,
  AE: 23, GB: 22, VA: 22, VG: 24,
};

export function jsonResp(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": status === 200 ? "public, max-age=180" : "no-store",
      "Access-Control-Allow-Origin": "*",
      ...extraHeaders,
    },
  });
}

function isPrivateIp(host) {
  const ip4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ip4) {
    const [a, b] = [Number(ip4[1]), Number(ip4[2])];
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }
  if (host.includes(":")) return true; // disallow raw IPv6 targets in web fetchers
  return false;
}

export function normalizePublicDomain(raw) {
  if (!raw) return null;
  const cleaned = String(raw).trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0].split(":")[0].replace(/\.$/, "");
  if (!DOMAIN_RE.test(cleaned)) return null;
  if (BLOCKED_SUFFIXES.some((s) => cleaned.endsWith(s))) return null;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(cleaned)) return null;
  return cleaned;
}

export function normalizePublicUrl(raw) {
  if (!raw) return null;
  let s = String(raw).trim();
  if (!/^https?:\/\//i.test(s)) s = `https://${s}`;
  let u;
  try {
    u = new URL(s);
  } catch {
    return null;
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") return null;
  const host = u.hostname.toLowerCase();
  if (!host || host === "localhost" || isPrivateIp(host) || BLOCKED_SUFFIXES.some((suf) => host.endsWith(suf))) {
    return null;
  }
  if (!DOMAIN_RE.test(host)) return null;
  return u.toString();
}

async function fetchWithTimeout(url, init = {}, timeoutMs = 7000) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    return await fetch(url, {
      ...init,
      signal: ctrl.signal,
      headers: { "User-Agent": UA, ...(init.headers || {}) },
    });
  } finally {
    clearTimeout(timer);
  }
}

async function fetchJson(url, init = {}, timeoutMs = 7000) {
  const resp = await fetchWithTimeout(url, { ...init, headers: { Accept: "application/json", ...(init.headers || {}) } }, timeoutMs);
  if (resp.status === 404) return { status: 404, data: null };
  if (!resp.ok) return { status: resp.status, data: null, error: `upstream_${resp.status}` };
  return { status: resp.status, data: await resp.json() };
}

async function queryDoh(name, type = "A") {
  const u = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;
  const r = await fetchJson(u, { headers: { Accept: "application/dns-json" } });
  if (!r.data || !Array.isArray(r.data.Answer)) return [];
  return r.data.Answer.map((a) => ({
    name: a.name,
    type: a.type,
    ttl: a.TTL,
    data: String(a.data || "").replace(/^"|"$/g, ""),
  }));
}

function htmlToMarkdown(html) {
  const clean = html
    .replace(/<script[\s\S]*?<\/script>/gi, "")
    .replace(/<style[\s\S]*?<\/style>/gi, "")
    .replace(/<noscript[\s\S]*?<\/noscript>/gi, "")
    .replace(/<svg[\s\S]*?<\/svg>/gi, "")
    .replace(/<!--[\s\S]*?-->/g, "");
  return clean
    .replace(/<h1[^>]*>([\s\S]*?)<\/h1>/gi, "\n# $1\n")
    .replace(/<h2[^>]*>([\s\S]*?)<\/h2>/gi, "\n## $1\n")
    .replace(/<h3[^>]*>([\s\S]*?)<\/h3>/gi, "\n### $1\n")
    .replace(/<a[^>]+href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi, "[$2]($1)")
    .replace(/<li[^>]*>([\s\S]*?)<\/li>/gi, "- $1\n")
    .replace(/<(?:p|div|br|tr|section|article|header|footer)[^>]*>/gi, "\n")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/[ \t]+/g, " ")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

function extractMeta(html) {
  const get = (re) => {
    const m = html.match(re);
    return m ? m[1].replace(/\s+/g, " ").trim() : "";
  };
  return {
    title: get(/<title[^>]*>([\s\S]*?)<\/title>/i),
    description:
      get(/<meta[^>]+name=["']description["'][^>]+content=["']([^"']*)["']/i) ||
      get(/<meta[^>]+content=["']([^"']*)["'][^>]+name=["']description["']/i),
    canonical:
      get(/<link[^>]+rel=["']canonical["'][^>]+href=["']([^"']*)["']/i) ||
      get(/<link[^>]+href=["']([^"']*)["'][^>]+rel=["']canonical["']/i),
    og_title: get(/<meta[^>]+property=["']og:title["'][^>]+content=["']([^"']*)["']/i),
    og_description: get(/<meta[^>]+property=["']og:description["'][^>]+content=["']([^"']*)["']/i),
    robots: get(/<meta[^>]+name=["']robots["'][^>]+content=["']([^"']*)["']/i),
  };
}

// 1. DNS RDAP
export async function handleDnsRdap(params) {
  const domain = normalizePublicDomain(params.get("domain"));
  if (!domain) return jsonResp({ error: "invalid_domain" }, 400);
  const r = await fetchJson(`https://rdap.org/domain/${encodeURIComponent(domain)}`, { redirect: "follow" });
  if (!r.data) return jsonResp({ error: "rdap_not_found", domain, status: r.status }, r.status === 404 ? 404 : 502);
  const d = r.data;
  const events = {};
  for (const ev of d.events || []) events[ev.eventAction] = ev.eventDate;
  const registrarEntity = (d.entities || []).find((e) => (e.roles || []).includes("registrar"));
  const registrar = registrarEntity?.vcardArray?.[1]?.find((x) => x[0] === "fn")?.[3] || registrarEntity?.handle || null;
  return jsonResp({
    domain: d.ldhName || domain,
    status: d.status || [],
    registrar,
    nameservers: (d.nameservers || []).map((n) => n.ldhName).filter(Boolean),
    dnssec_signed: Boolean(d.secureDNS?.delegationSigned),
    events,
    source: "rdap.org",
  });
}

// 2. DNS Records
export async function handleDnsRecords(params) {
  const domain = normalizePublicDomain(params.get("domain"));
  const type = (params.get("type") || "A").toUpperCase();
  const allowed = new Set(["A", "AAAA", "MX", "TXT", "NS", "CAA", "CNAME", "SOA"]);
  if (!domain) return jsonResp({ error: "invalid_domain" }, 400);
  if (!allowed.has(type)) return jsonResp({ error: "invalid_record_type", allowed: [...allowed] }, 400);
  const records = await queryDoh(domain, type);
  return jsonResp({ domain, type, count: records.length, records, source: "cloudflare-dns.com" });
}

// 3. DNS Email Auth
export async function handleDnsEmailAuth(params) {
  const domain = normalizePublicDomain(params.get("domain"));
  if (!domain) return jsonResp({ error: "invalid_domain" }, 400);
  const [txt, dmarc, mx, caa, bimi] = await Promise.all([
    queryDoh(domain, "TXT"),
    queryDoh(`_dmarc.${domain}`, "TXT"),
    queryDoh(domain, "MX"),
    queryDoh(domain, "CAA"),
    queryDoh(`default._bimi.${domain}`, "TXT"),
  ]);
  const spf = txt.map((x) => x.data).find((s) => s.toLowerCase().startsWith("v=spf1")) || null;
  const dmarcRec = dmarc.map((x) => x.data).find((s) => s.toLowerCase().startsWith("v=dmarc1")) || null;
  const dmarcPolicy = dmarcRec ? (dmarcRec.match(/\bp=([a-z]+)/i)?.[1]?.toLowerCase() || null) : null;
  const bimiRec = bimi.map((x) => x.data).find((s) => s.toLowerCase().startsWith("v=bimi1")) || null;
  let score = 0;
  if (mx.length > 0) score += 20;
  if (spf) score += 30;
  if (dmarcRec) score += dmarcPolicy === "reject" || dmarcPolicy === "quarantine" ? 35 : 20;
  if (caa.length > 0) score += 10;
  if (bimiRec) score += 5;
  return jsonResp({
    domain,
    email_security_score: Math.min(100, score),
    mx: mx.map((x) => x.data),
    spf,
    dmarc: dmarcRec,
    dmarc_policy: dmarcPolicy,
    caa: caa.map((x) => x.data),
    bimi: bimiRec,
    source: "cloudflare-dns.com",
  });
}

// 4. Web Security Headers
export async function handleWebHeaders(params) {
  const target = normalizePublicUrl(params.get("url"));
  if (!target) return jsonResp({ error: "invalid_public_url" }, 400);
  const resp = await fetchWithTimeout(target, { method: "GET", redirect: "follow" });
  const h = resp.headers;
  const checks = {
    strict_transport_security: h.get("strict-transport-security"),
    content_security_policy: h.get("content-security-policy"),
    x_content_type_options: h.get("x-content-type-options"),
    x_frame_options: h.get("x-frame-options"),
    referrer_policy: h.get("referrer-policy"),
    permissions_policy: h.get("permissions-policy"),
    cross_origin_opener_policy: h.get("cross-origin-opener-policy"),
  };
  let score = 0;
  if (resp.url.startsWith("https://")) score += 20;
  if (checks.strict_transport_security) score += 20;
  if (checks.content_security_policy) score += 20;
  if (checks.x_content_type_options) score += 10;
  if (checks.x_frame_options) score += 10;
  if (checks.referrer_policy) score += 10;
  if (checks.permissions_policy) score += 10;
  const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 55 ? "C" : score >= 35 ? "D" : "F";
  return jsonResp({
    requested_url: target,
    final_url: resp.url,
    status: resp.status,
    grade,
    score,
    security_headers: checks,
    server: h.get("server"),
    content_type: h.get("content-type"),
  });
}

// 5. Web Page to Markdown (with SHA-256 content hash)
export async function handleWebMarkdown(params) {
  const target = normalizePublicUrl(params.get("url"));
  if (!target) return jsonResp({ error: "invalid_public_url" }, 400);
  const resp = await fetchWithTimeout(target, { method: "GET", redirect: "follow" });
  if (!resp.ok) return jsonResp({ error: "fetch_failed", status: resp.status, url: target }, 502);
  const html = (await resp.text()).slice(0, 150_000);
  const meta = extractMeta(html);
  const markdown = htmlToMarkdown(html).slice(0, 24_000);
  const words = markdown ? markdown.split(/\s+/).length : 0;
  const hashBuf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(markdown));
  const contentSha256 = Array.from(new Uint8Array(hashBuf), (b) => b.toString(16).padStart(2, "0")).join("");
  return jsonResp({ url: resp.url, status: resp.status, meta, word_count: words, content_sha256: contentSha256, markdown });
}

// 6. Web SEO & Agent Readiness
export async function handleWebSeo(params) {
  const target = normalizePublicUrl(params.get("url"));
  if (!target) return jsonResp({ error: "invalid_public_url" }, 400);
  const resp = await fetchWithTimeout(target, { method: "GET", redirect: "follow" });
  if (!resp.ok) return jsonResp({ error: "fetch_failed", status: resp.status }, 502);
  const html = (await resp.text()).slice(0, 150_000);
  const meta = extractMeta(html);
  const h1 = [...html.matchAll(/<h1[^>]*>([\s\S]*?)<\/h1>/gi)].map((m) => m[1].replace(/<[^>]+>/g, "").trim()).slice(0, 5);
  const h2 = [...html.matchAll(/<h2[^>]*>([\s\S]*?)<\/h2>/gi)].map((m) => m[1].replace(/<[^>]+>/g, "").trim()).slice(0, 10);
  const jsonLdCount = (html.match(/application\/ld\+json/gi) || []).length;
  const issues = [];
  if (!meta.title) issues.push("missing_title");
  else if (meta.title.length > 65) issues.push("title_gt_65_chars");
  if (!meta.description) issues.push("missing_meta_description");
  if (h1.length === 0) issues.push("missing_h1");
  if (h1.length > 1) issues.push("multiple_h1");
  if (!meta.canonical) issues.push("missing_canonical");
  if (!meta.og_title) issues.push("missing_og_title");
  return jsonResp({ url: resp.url, status: resp.status, meta, h1, h2, json_ld_blocks: jsonLdCount, issues });
}

// 7. Web Sitemap & Robots AI Directives
export async function handleWebSitemap(params) {
  const domain = normalizePublicDomain(params.get("domain"));
  if (!domain) return jsonResp({ error: "invalid_domain" }, 400);
  const [robotsRes, llmsRes, sitemapRes] = await Promise.all([
    fetchWithTimeout(`https://${domain}/robots.txt`).catch(() => null),
    fetchWithTimeout(`https://${domain}/llms.txt`).catch(() => null),
    fetchWithTimeout(`https://${domain}/sitemap.xml`).catch(() => null),
  ]);
  const robotsTxt = robotsRes && robotsRes.ok ? (await robotsRes.text()).slice(0, 32_000) : "";
  const sitemapXml = sitemapRes && sitemapRes.ok ? (await sitemapRes.text()).slice(0, 100_000) : "";
  const sitemapsInRobots = [...robotsTxt.matchAll(/^sitemap:\s*(\S+)/gim)].map((m) => m[1]);
  const urls = [...sitemapXml.matchAll(/<loc>([^<]+)<\/loc>/gi)].map((m) => m[1].trim()).slice(0, 100);
  const aiBots = ["gptbot", "claudebot", "google-extended", "perplexitybot", "ccbot", "anthropic-ai"];
  const aiRules = {};
  let cur = "";
  for (const line of robotsTxt.split(/\r?\n/)) {
    const clean = line.split("#")[0].trim();
    if (!clean || !clean.includes(":")) continue;
    const [k, ...rest] = clean.split(":");
    const key = k.trim().toLowerCase();
    const val = rest.join(":").trim();
    if (key === "user-agent") cur = val.toLowerCase();
    else if ((key === "allow" || key === "disallow") && aiBots.includes(cur)) {
      (aiRules[cur] ||= []).push(`${key}:${val}`);
    }
  }
  return jsonResp({
    domain,
    robots_txt_present: Boolean(robotsRes?.ok),
    llms_txt_present: Boolean(llmsRes?.ok),
    sitemap_xml_present: Boolean(sitemapRes?.ok),
    sitemaps_declared: sitemapsInRobots,
    ai_crawler_rules: aiRules,
    sample_urls_count: urls.length,
    sample_urls: urls.slice(0, 50),
  });
}

// 8. Web Links Extractor
export async function handleWebLinks(params) {
  const target = normalizePublicUrl(params.get("url"));
  if (!target) return jsonResp({ error: "invalid_public_url" }, 400);
  const resp = await fetchWithTimeout(target, { redirect: "follow" });
  if (!resp.ok) return jsonResp({ error: "fetch_failed", status: resp.status }, 502);
  const base = new URL(resp.url);
  const html = (await resp.text()).slice(0, 150_000);
  const internal = [];
  const external = [];
  const seen = new Set();
  for (const m of html.matchAll(/<a[^>]+href=["']([^"'#]+)["'][^>]*>([\s\S]*?)<\/a>/gi)) {
    try {
      const resolved = new URL(m[1].trim(), base);
      if (resolved.protocol !== "https:" && resolved.protocol !== "http:") continue;
      const href = resolved.toString();
      if (seen.has(href)) continue;
      seen.add(href);
      const text = m[2].replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim().slice(0, 100);
      const entry = { url: href, text };
      if (resolved.hostname === base.hostname) internal.push(entry);
      else external.push(entry);
    } catch {
      continue;
    }
  }
  return jsonResp({
    url: resp.url,
    internal_count: internal.length,
    external_count: external.length,
    internal: internal.slice(0, 50),
    external: external.slice(0, 50),
  });
}

// 9. Web Tech Stack Fingerprint
export async function handleWebTech(params) {
  const target = normalizePublicUrl(params.get("url"));
  if (!target) return jsonResp({ error: "invalid_public_url" }, 400);
  const resp = await fetchWithTimeout(target, { redirect: "follow" });
  const h = resp.headers;
  const html = resp.ok ? (await resp.text()).slice(0, 100_000) : "";
  const detected = [];
  const add = (name, category, signal) => detected.push({ name, category, signal });
  const srv = (h.get("server") || "").toLowerCase();
  const powered = (h.get("x-powered-by") || "").toLowerCase();
  if (srv.includes("cloudflare") || h.get("cf-ray")) add("Cloudflare", "CDN/Edge", "header");
  if (h.get("x-vercel-id") || srv.includes("vercel")) add("Vercel", "Hosting", "header");
  if (h.get("x-amz-cf-id") || srv.includes("cloudfront")) add("AWS CloudFront", "CDN", "header");
  if (h.get("x-served-by")?.includes("cache-") || h.get("fastly-debug-digest")) add("Fastly", "CDN", "header");
  if (srv.includes("nginx")) add("Nginx", "Web Server", "server header");
  if (powered.includes("next.js") || html.includes("__NEXT_DATA__") || html.includes("/_next/static")) add("Next.js", "Framework", "html/header");
  if (html.includes("wp-content/") || html.includes("wp-includes/")) add("WordPress", "CMS", "html");
  if (html.includes("cdn.shopify.com") || h.get("x-shopid")) add("Shopify", "Ecommerce", "html/header");
  if (html.includes("js.stripe.com")) add("Stripe", "Payments", "script");
  if (html.includes("googletagmanager.com") || html.includes("gtag(")) add("Google Analytics / GTM", "Analytics", "script");
  if (html.includes("data-reactroot") || html.includes("__REACT")) add("React", "UI", "html");
  if (html.includes("nuxt") || html.includes("__NUXT__")) add("Nuxt", "Framework", "html");
  if (html.includes("astro-island")) add("Astro", "Framework", "html");
  return jsonResp({ url: resp.url, status: resp.status, server: h.get("server"), detected });
}

// 10. Email Domain Deliverability Pre-Check (DNS-only)
export async function handleVerifyEmailDomain(params) {
  const emailRaw = (params.get("email") || "").trim();
  const domainRaw = params.get("domain") || (emailRaw.includes("@") ? emailRaw.split("@").pop() : "");
  const localPart = emailRaw.includes("@") ? emailRaw.split("@")[0].toLowerCase() : null;
  const domain = normalizePublicDomain(domainRaw);
  if (!domain) return jsonResp({ error: "invalid_email_or_domain" }, 400);
  const syntaxValid = emailRaw ? /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(emailRaw) : true;
  const [mx, txt, dmarc] = await Promise.all([
    queryDoh(domain, "MX"),
    queryDoh(domain, "TXT"),
    queryDoh(`_dmarc.${domain}`, "TXT"),
  ]);
  const disposable = DISPOSABLE_DOMAINS.has(domain);
  const roleAccount = localPart ? ROLE_PREFIXES.has(localPart) : false;
  const hasMx = mx.length > 0;
  const hasSpf = txt.some((x) => x.data.toLowerCase().startsWith("v=spf1"));
  const hasDmarc = dmarc.some((x) => x.data.toLowerCase().startsWith("v=dmarc1"));
  const deliverableLikely = syntaxValid && hasMx && !disposable;
  return jsonResp({
    domain,
    syntax_valid: syntaxValid,
    disposable,
    role_account: roleAccount,
    has_mx: hasMx,
    mx_count: mx.length,
    has_spf: hasSpf,
    has_dmarc: hasDmarc,
    deliverable_likely: deliverableLikely,
  });
}

// 11. IBAN ISO 13616 Validator
export async function handleVerifyIban(params) {
  const raw = (params.get("iban") || "").replace(/\s+/g, "").toUpperCase();
  if (!raw || !/^[A-Z]{2}[0-9]{2}[A-Z0-9]{10,30}$/.test(raw)) {
    return jsonResp({ iban: raw, valid: false, reason: "invalid_format" });
  }
  const country = raw.slice(0, 2);
  const expectedLen = IBAN_LENGTHS[country] || null;
  if (expectedLen && raw.length !== expectedLen) {
    return jsonResp({ iban: raw, country, valid: false, reason: `expected_length_${expectedLen}`, actual_length: raw.length });
  }
  const rearranged = raw.slice(4) + raw.slice(0, 4);
  const numeric = rearranged.replace(/[A-Z]/g, (ch) => String(ch.charCodeAt(0) - 55));
  let rem = 0;
  for (let i = 0; i < numeric.length; i++) {
    rem = (rem * 10 + Number(numeric[i])) % 97;
  }
  return jsonResp({
    iban: raw,
    country,
    check_digits: raw.slice(2, 4),
    bban: raw.slice(4),
    length: raw.length,
    valid: rem === 1,
  });
}

// 12. GLEIF Legal Entity Identifier (LEI)
export async function handleVerifyLei(params) {
  const lei = (params.get("lei") || "").trim().toUpperCase();
  if (!/^[A-Z0-9]{20}$/.test(lei)) return jsonResp({ error: "invalid_lei_format" }, 400);
  const r = await fetchJson(`https://api.gleif.org/api/v1/lei-records/${encodeURIComponent(lei)}`);
  if (!r.data?.data) return jsonResp({ error: "lei_not_found", lei }, r.status === 404 ? 404 : 502);
  const attr = r.data.data.attributes || {};
  const ent = attr.entity || {};
  const reg = attr.registration || {};
  return jsonResp({
    lei,
    legal_name: ent.legalName?.name || null,
    status: ent.status || null,
    jurisdiction: ent.jurisdiction || null,
    legal_address: ent.legalAddress || null,
    headquarters_address: ent.headquartersAddress || null,
    registration_status: reg.status || null,
    next_renewal_date: reg.nextRenewalDate || null,
    source: "api.gleif.org",
  });
}

// 13. EU Commission VIES VAT Check
export async function handleVerifyEuVat(params) {
  const country = (params.get("country") || "").trim().toUpperCase();
  const number = (params.get("number") || "").replace(/[^A-Za-z0-9]/g, "").toUpperCase();
  if (!/^[A-Z]{2}$/.test(country) || number.length < 4 || number.length > 15) {
    return jsonResp({ error: "invalid_eu_vat_params" }, 400);
  }
  const r = await fetchJson("https://ec.europa.eu/taxation_customs/vies/rest-api/check-vat-number", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ countryCode: country, vatNumber: number }),
  });
  if (!r.data) return jsonResp({ error: "vies_upstream_error", status: r.status }, 502);
  return jsonResp({
    country_code: r.data.countryCode || country,
    vat_number: r.data.vatNumber || number,
    valid: Boolean(r.data.valid),
    name: r.data.name || null,
    address: r.data.address || null,
    request_date: r.data.requestDate || null,
    source: "ec.europa.eu/vies",
  });
}

// 14. ECB Exchange Rates (Frankfurter)
export async function handleFinanceFx(params) {
  const base = (params.get("base") || "USD").trim().toUpperCase();
  const to = (params.get("to") || "EUR,GBP,JPY,CHF,CAD").trim().toUpperCase();
  const date = (params.get("date") || "").trim();
  if (!/^[A-Z]{3}$/.test(base)) return jsonResp({ error: "invalid_base_currency" }, 400);
  if (date && !/^\d{4}-\d{2}-\d{2}$/.test(date)) return jsonResp({ error: "invalid_date_format" }, 400);
  const path = date ? `/v1/${date}` : "/v1/latest";
  const u = `https://api.frankfurter.dev${path}?base=${encodeURIComponent(base)}&symbols=${encodeURIComponent(to)}`;
  const r = await fetchJson(u);
  if (!r.data) return jsonResp({ error: "fx_upstream_error", status: r.status }, r.status === 404 ? 404 : 502);
  return jsonResp({ ...r.data, source: "api.frankfurter.dev (ECB)" });
}

// 15 & 16. SEC EDGAR Company & GAAP Facts
let secTickerCache = null;
async function resolveSecTicker(raw) {
  const ticker = String(raw || "").trim().toUpperCase().replace(/[^A-Z0-9.-]/g, "");
  if (!ticker || ticker.length > 10) return null;
  if (!secTickerCache) {
    const r = await fetchJson("https://www.sec.gov/files/company_tickers.json");
    if (!r.data) return null;
    const m = new Map();
    for (const k of Object.keys(r.data)) {
      const row = r.data[k];
      if (row?.ticker && row?.cik_str !== undefined) {
        m.set(String(row.ticker).toUpperCase(), {
          cik: String(row.cik_str).padStart(10, "0"),
          title: row.title,
          ticker: String(row.ticker).toUpperCase(),
        });
      }
    }
    secTickerCache = m;
  }
  return secTickerCache.get(ticker) || null;
}

export async function handleSecCompany(params) {
  const hit = await resolveSecTicker(params.get("ticker"));
  if (!hit) return jsonResp({ error: "ticker_not_found" }, 404);
  const r = await fetchJson(`https://data.sec.gov/submissions/CIK${hit.cik}.json`);
  if (!r.data) return jsonResp({ error: "sec_upstream_error" }, 502);
  const sub = r.data;
  const recent = sub.filings?.recent || {};
  const cikNum = String(Number(sub.cik));
  const filings = [];
  const lim = Math.min(Math.max(Number(params.get("limit") || 15), 1), 30);
  const formFilter = (params.get("form") || "").trim().toUpperCase();
  for (let i = 0; i < (recent.accessionNumber || []).length && filings.length < lim; i++) {
    const form = recent.form[i];
    if (formFilter && form.toUpperCase() !== formFilter) continue;
    const acc = recent.accessionNumber[i];
    const doc = recent.primaryDocument?.[i] || "";
    filings.push({
      form,
      filing_date: recent.filingDate?.[i] || "",
      report_date: recent.reportDate?.[i] || "",
      accession_number: acc,
      url: `https://www.sec.gov/Archives/edgar/data/${cikNum}/${acc.replace(/-/g, "")}/${doc}`,
    });
  }
  return jsonResp({
    ticker: hit.ticker,
    cik: hit.cik,
    name: sub.name || hit.title,
    sic: sub.sic || "",
    sic_description: sub.sicDescription || "",
    fiscal_year_end: sub.fiscalYearEnd || "",
    filings,
    source: "data.sec.gov",
  });
}

export async function handleSecFacts(params) {
  const hit = await resolveSecTicker(params.get("ticker"));
  if (!hit) return jsonResp({ error: "ticker_not_found" }, 404);
  const r = await fetchJson(`https://data.sec.gov/api/xbrl/companyfacts/CIK${hit.cik}.json`);
  if (!r.data) return jsonResp({ error: "sec_upstream_error" }, 502);
  const usGaap = r.data.facts?.["us-gaap"] || {};
  const tags = [
    "Revenues",
    "RevenueFromContractWithCustomerExcludingAssessedTax",
    "NetIncomeLoss",
    "Assets",
    "Liabilities",
    "CashAndCashEquivalentsAtCarryingValue",
    "NetCashProvidedByUsedInOperatingActivities",
    "CommonStockSharesOutstanding",
  ];
  const metrics = {};
  for (const tag of tags) {
    const entry = usGaap[tag];
    if (!entry?.units) continue;
    const uKey = entry.units.USD ? "USD" : entry.units.shares ? "shares" : Object.keys(entry.units)[0];
    const rows = (entry.units[uKey] || [])
      .filter((x) => (x.form === "10-K" || x.form === "20-F") && x.val !== undefined)
      .sort((a, b) => String(b.end || "").localeCompare(String(a.end || "")));
    const seen = new Set();
    const annual = [];
    for (const row of rows) {
      const key = `${row.end}:${row.fy}`;
      if (seen.has(key)) continue;
      seen.add(key);
      annual.push({ fy: row.fy, end: row.end, filed: row.filed, val: row.val });
      if (annual.length >= 5) break;
    }
    if (annual.length) metrics[tag] = { unit: uKey, annual };
  }
  return jsonResp({ ticker: hit.ticker, cik: hit.cik, entity_name: r.data.entityName || hit.title, metrics, source: "data.sec.gov" });
}

// 17. DeFiLlama Protocol TVL
export async function handleDefiProtocol(params) {
  const slug = (params.get("slug") || "").trim().toLowerCase().replace(/[^a-z0-9-]/g, "");
  if (!slug) return jsonResp({ error: "invalid_protocol_slug" }, 400);
  const r = await fetchJson(`https://api.llama.fi/protocol/${encodeURIComponent(slug)}`);
  if (!r.data) return jsonResp({ error: "protocol_not_found", slug }, r.status === 404 ? 404 : 502);
  const d = r.data;
  const currentChainTvls = d.currentChainTvls || {};
  const totalTvl = Object.entries(currentChainTvls)
    .filter(([k]) => !k.includes("-") && k !== "borrowed" && k !== "staking" && k !== "pool2")
    .reduce((acc, [, v]) => acc + (Number(v) || 0), 0);
  return jsonResp({
    slug,
    name: d.name,
    symbol: d.symbol,
    category: d.category,
    chains: d.chains || [],
    tvl_usd: Math.round(totalTvl),
    current_chain_tvls: currentChainTvls,
    audits: d.audits,
    url: d.url,
    source: "api.llama.fi",
  });
}

// 18. DeFiLlama Yield Pools
export async function handleDefiYields(params) {
  const chain = (params.get("chain") || "").trim().toLowerCase();
  const stableOnly = params.get("stablecoin") === "true";
  const minTvl = Number(params.get("min_tvl") || 100000);
  const limit = Math.min(Math.max(Number(params.get("limit") || 15), 1), 40);
  const r = await fetchJson("https://yields.llama.fi/pools", {}, 9000);
  if (!Array.isArray(r.data?.data)) return jsonResp({ error: "yields_upstream_error" }, 502);
  const filtered = r.data.data
    .filter((p) => (p.tvlUsd || 0) >= minTvl)
    .filter((p) => (!chain ? true : String(p.chain || "").toLowerCase() === chain))
    .filter((p) => (!stableOnly ? true : Boolean(p.stablecoin)))
    .sort((a, b) => (b.apy || 0) - (a.apy || 0))
    .slice(0, limit)
    .map((p) => ({
      pool: p.pool,
      chain: p.chain,
      project: p.project,
      symbol: p.symbol,
      tvl_usd: Math.round(p.tvlUsd || 0),
      apy: Number((p.apy || 0).toFixed(4)),
      apy_base: p.apyBase,
      apy_reward: p.apyReward,
      stablecoin: Boolean(p.stablecoin),
    }));
  return jsonResp({ chain: chain || "all", stablecoin_only: stableOnly, count: filtered.length, pools: filtered, source: "yields.llama.fi" });
}

// 19. DeFiLlama Token Price
export async function handleCryptoTokenPrice(params) {
  const chain = (params.get("chain") || "base").trim().toLowerCase().replace(/[^a-z0-9_-]/g, "");
  const address = (params.get("address") || "").trim();
  if (!address || address.length < 20 || address.length > 80) return jsonResp({ error: "invalid_token_address" }, 400);
  const key = `${chain}:${address}`;
  const r = await fetchJson(`https://coins.llama.fi/prices/current/${encodeURIComponent(key)}`);
  const hit = r.data?.coins?.[key] || Object.values(r.data?.coins || {})[0];
  if (!hit) return jsonResp({ error: "token_price_not_found", key }, 404);
  return jsonResp({ chain, address, ...hit, source: "coins.llama.fi" });
}

// 20. Sourcify Smart Contract Verification Check
export async function handleContractVerified(params) {
  const chainId = (params.get("chainId") || "8453").trim();
  const address = (params.get("address") || "").trim();
  if (!/^\d+$/.test(chainId) || !/^0x[0-9a-fA-F]{40}$/.test(address)) {
    return jsonResp({ error: "invalid_chain_or_address" }, 400);
  }
  const r = await fetchJson(`https://sourcify.dev/server/v2/contract/${chainId}/${address}`);
  if (r.status === 404) {
    return jsonResp({ chainId: Number(chainId), address, verified: false, match: null, source: "sourcify.dev" });
  }
  if (!r.data) return jsonResp({ error: "sourcify_upstream_error", status: r.status }, 502);
  return jsonResp({
    chainId: Number(chainId),
    address,
    verified: Boolean(r.data.match),
    match: r.data.match,
    creation_match: r.data.creationMatch || null,
    runtime_match: r.data.runtimeMatch || null,
    verified_at: r.data.verifiedAt || null,
    source: "sourcify.dev",
  });
}

// 21. Package CVE & Maintenance Audit (OSV + npm/PyPI/crates)
export async function handleSecurityPkg(params) {
  const eco = (params.get("ecosystem") || "").trim().toLowerCase();
  const name = (params.get("name") || "").trim();
  const version = (params.get("version") || "").trim();
  const ecoMap = { npm: "npm", pypi: "PyPI", crates: "crates.io" };
  if (!ecoMap[eco]) return jsonResp({ error: "unsupported_ecosystem", supported: Object.keys(ecoMap) }, 400);
  if (!name || name.length > 150 || name.includes("..")) return jsonResp({ error: "invalid_package_name" }, 400);

  let meta = null;
  if (eco === "npm") {
    const r = await fetchJson(`https://registry.npmjs.org/${encodeURIComponent(name)}`);
    if (r.data) {
      const latest = r.data["dist-tags"]?.latest || "";
      const vDoc = r.data.versions?.[latest] || {};
      meta = {
        name: r.data.name || name,
        latest_version: latest,
        license: typeof vDoc.license === "string" ? vDoc.license : vDoc.license?.type || "",
        deprecated: Boolean(vDoc.deprecated),
        modified: r.data.time?.modified || "",
      };
    }
  } else if (eco === "pypi") {
    const r = await fetchJson(`https://pypi.org/pypi/${encodeURIComponent(name)}/json`);
    if (r.data?.info) {
      const info = r.data.info;
      meta = {
        name: info.name || name,
        latest_version: info.version || "",
        license: info.license_expression || info.license || "",
        deprecated: Boolean(info.yanked),
        modified: r.data.releases?.[info.version]?.[0]?.upload_time_iso_8601 || "",
      };
    }
  } else {
    const r = await fetchJson(`https://crates.io/api/v1/crates/${encodeURIComponent(name)}`);
    if (r.data?.crate) {
      const c = r.data.crate;
      meta = {
        name: c.name || name,
        latest_version: c.max_stable_version || c.max_version || "",
        license: (r.data.versions || [])[0]?.license || "",
        deprecated: false,
        modified: c.updated_at || "",
      };
    }
  }
  if (!meta) return jsonResp({ error: "package_not_found", ecosystem: eco, name }, 404);

  const targetVer = version || meta.latest_version;
  const osv = await fetchJson("https://api.osv.dev/v1/query", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ package: { name: meta.name, ecosystem: ecoMap[eco] }, ...(targetVer ? { version: targetVer } : {}) }),
  });
  const vulns = (osv.data?.vulns || []).slice(0, 20).map((v) => ({
    id: v.id,
    aliases: v.aliases || [],
    summary: v.summary || "",
    published: v.published || "",
  }));
  let score = 0;
  const flags = [];
  if (vulns.length) {
    flags.push(`known_vulnerabilities:${vulns.length}`);
    score += Math.min(60, 25 + vulns.length * 10);
  }
  if (meta.deprecated) {
    flags.push("deprecated_or_yanked");
    score += 30;
  }
  if (!meta.license) {
    flags.push("missing_license");
    score += 10;
  }
  return jsonResp({
    ecosystem: eco,
    package: meta.name,
    audited_version: targetVer,
    latest_version: meta.latest_version,
    license: meta.license,
    deprecated: meta.deprecated,
    risk_score: Math.min(100, score),
    flags,
    vulnerability_count: vulns.length,
    vulnerabilities: vulns,
    sources: ["api.osv.dev", eco],
  });
}

// 22. Hacker News Search & Stories
export async function handleHackerNews(params) {
  const q = (params.get("q") || "").trim();
  const limit = Math.min(Math.max(Number(params.get("limit") || 15), 1), 30);
  const url = q
    ? `https://hn.algolia.com/api/v1/search?query=${encodeURIComponent(q)}&tags=story&hitsPerPage=${limit}`
    : `https://hn.algolia.com/api/v1/search?tags=front_page&hitsPerPage=${limit}`;
  const r = await fetchJson(url);
  if (!Array.isArray(r.data?.hits)) return jsonResp({ error: "hn_upstream_error" }, 502);
  return jsonResp({
    query: q || "front_page",
    count: r.data.hits.length,
    stories: r.data.hits.map((h) => ({
      id: h.objectID,
      title: h.title,
      url: h.url || `https://news.ycombinator.com/item?id=${h.objectID}`,
      points: h.points,
      comments: h.num_comments,
      author: h.author,
      created_at: h.created_at,
    })),
    source: "hn.algolia.com",
  });
}

// 23. arXiv Paper Search
export async function handleArxiv(params) {
  const q = (params.get("q") || "machine learning").trim();
  const limit = Math.min(Math.max(Number(params.get("limit") || 10), 1), 25);
  const u = `https://export.arxiv.org/api/query?search_query=all:${encodeURIComponent(q)}&start=0&max_results=${limit}&sortBy=submittedDate&sortOrder=descending`;
  const resp = await fetchWithTimeout(u);
  if (!resp.ok) return jsonResp({ error: "arxiv_upstream_error", status: resp.status }, 502);
  const xml = await resp.text();
  const entries = [...xml.matchAll(/<entry>([\s\S]*?)<\/entry>/gi)].map((m) => {
    const e = m[1];
    const tag = (t) => (e.match(new RegExp(`<${t}[^>]*>([\\s\\S]*?)<\\/${t}>`, "i"))?.[1] || "").replace(/\s+/g, " ").trim();
    const authors = [...e.matchAll(/<author>\s*<name>([^<]+)<\/name>/gi)].map((a) => a[1].trim());
    return {
      id: tag("id"),
      title: tag("title"),
      published: tag("published"),
      authors: authors.slice(0, 8),
      summary: tag("summary").slice(0, 600),
    };
  });
  return jsonResp({ query: q, count: entries.length, papers: entries, source: "export.arxiv.org" });
}

// 24. US FDA Enforcement Recalls
export async function handleFdaRecalls(params) {
  const kind = (params.get("type") || "food").trim().toLowerCase();
  const allowed = new Set(["food", "drug", "device"]);
  if (!allowed.has(kind)) return jsonResp({ error: "invalid_type", allowed: [...allowed] }, 400);
  const q = (params.get("q") || "").trim();
  const limit = Math.min(Math.max(Number(params.get("limit") || 10), 1), 25);
  const searchPart = q ? `search=reason_for_recall:${encodeURIComponent(q)}+OR+product_description:${encodeURIComponent(q)}&` : "";
  const u = `https://api.fda.gov/${kind}/enforcement.json?${searchPart}sort=report_date:desc&limit=${limit}`;
  const r = await fetchJson(u);
  if (r.status === 404) return jsonResp({ type: kind, query: q, count: 0, recalls: [], source: "api.fda.gov" });
  if (!Array.isArray(r.data?.results)) return jsonResp({ error: "fda_upstream_error", status: r.status }, 502);
  return jsonResp({
    type: kind,
    query: q,
    count: r.data.results.length,
    recalls: r.data.results.map((x) => ({
      recall_number: x.recall_number,
      status: x.status,
      classification: x.classification,
      report_date: x.report_date,
      recalling_firm: x.recalling_firm,
      product_description: (x.product_description || "").slice(0, 250),
      reason_for_recall: (x.reason_for_recall || "").slice(0, 250),
      state: x.state,
      country: x.country,
    })),
    source: "api.fda.gov",
  });
}

// 25. Public IP Network/ASN RDAP
export async function handleGeoIp(params) {
  const ip = (params.get("ip") || "").trim();
  if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(ip) || isPrivateIp(ip)) {
    return jsonResp({ error: "invalid_or_private_ipv4" }, 400);
  }
  const r = await fetchJson(`https://rdap.arin.net/registry/ip/${encodeURIComponent(ip)}`, { redirect: "follow" });
  if (!r.data) return jsonResp({ error: "ip_rdap_not_found", ip }, r.status === 404 ? 404 : 502);
  const d = r.data;
  return jsonResp({
    ip,
    name: d.name || null,
    handle: d.handle || null,
    start_address: d.startAddress || null,
    end_address: d.endAddress || null,
    country: d.country || null,
    type: d.type || null,
    cidrs: d.cidr0_cidrs || [],
    source: "rdap.arin.net",
  });
}

// 26. Structured HTML Table Extractor
export async function handleWebTables(params) {
  const target = normalizePublicUrl(params.get("url"));
  if (!target) return jsonResp({ error: "invalid_public_url" }, 400);
  const resp = await fetchWithTimeout(target, { redirect: "follow" });
  if (!resp.ok) return jsonResp({ error: "fetch_failed", status: resp.status }, 502);
  const html = (await resp.text()).slice(0, 200_000);
  const cleanCell = (s) =>
    s
      .replace(/<[^>]+>/g, " ")
      .replace(/&nbsp;/gi, " ")
      .replace(/&amp;/gi, "&")
      .replace(/&lt;/gi, "<")
      .replace(/&gt;/gi, ">")
      .replace(/&quot;/gi, '"')
      .replace(/&#39;/gi, "'")
      .replace(/\s+/g, " ")
      .trim();
  const tables = [];
  for (const tm of html.matchAll(/<table[^>]*>([\s\S]*?)<\/table>/gi)) {
    const tHtml = tm[1];
    const rows = [];
    for (const rm of tHtml.matchAll(/<tr[^>]*>([\s\S]*?)<\/tr>/gi)) {
      const cells = [...rm[1].matchAll(/<t[hd][^>]*>([\s\S]*?)<\/t[hd]>/gi)].map((c) => cleanCell(c[1]));
      if (cells.length) rows.push(cells);
    }
    if (rows.length) {
      const headers = rows[0];
      const dataRows = rows.slice(1, 51);
      tables.push({ headers, row_count: rows.length - 1, rows: dataRows });
      if (tables.length >= 10) break;
    }
  }
  return jsonResp({ url: resp.url, table_count: tables.length, tables });
}

// 27. Block-Cited Multi-Chain EVM Gas Percentiles (EIP-1559 eth_feeHistory)
const EVM_RPCS = {
  base: { chainId: 8453, rpc: "https://mainnet.base.org" },
  ethereum: { chainId: 1, rpc: "https://ethereum-rpc.publicnode.com" },
  arbitrum: { chainId: 42161, rpc: "https://arb1.arbitrum.io/rpc" },
  optimism: { chainId: 10, rpc: "https://mainnet.optimism.io" },
};

async function rpcCall(rpcUrl, method, params) {
  const r = await fetchJson(rpcUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  return r.data?.result ?? null;
}

function weiHexToGwei(hexStr) {
  if (!hexStr) return 0;
  return Number((Number(BigInt(hexStr)) / 1e9).toFixed(6));
}

export async function handleEvmGas(params) {
  const chainKey = (params.get("chain") || "base").trim().toLowerCase();
  const cfg = EVM_RPCS[chainKey];
  if (!cfg) return jsonResp({ error: "unsupported_chain", supported: Object.keys(EVM_RPCS) }, 400);
  const [block, hist] = await Promise.all([
    rpcCall(cfg.rpc, "eth_getBlockByNumber", ["latest", false]),
    rpcCall(cfg.rpc, "eth_feeHistory", ["0x5", "latest", [10, 50, 90, 99]]),
  ]);
  if (!block || !hist) return jsonResp({ error: "rpc_upstream_error", chain: chainKey }, 502);
  const latestBaseFeeHex = (hist.baseFeePerGas || [])[hist.baseFeePerGas.length - 1] || block.baseFeePerGas || "0x0";
  const baseFeeGwei = weiHexToGwei(latestBaseFeeHex);
  const rewards = (hist.reward || []).filter((r) => Array.isArray(r) && r.length === 4);
  const medianIdx = (idx) => {
    if (!rewards.length) return 0;
    const vals = rewards.map((r) => weiHexToGwei(r[idx])).sort((a, b) => a - b);
    return vals[Math.floor(vals.length / 2)];
  };
  return jsonResp({
    chain: chainKey,
    chain_id: cfg.chainId,
    block_number: Number(BigInt(block.number)),
    block_hash: block.hash,
    block_timestamp: Number(BigInt(block.timestamp)),
    base_fee_gwei: baseFeeGwei,
    priority_fee_percentiles_gwei: {
      p10: medianIdx(0),
      p50: medianIdx(1),
      p90: medianIdx(2),
      p99: medianIdx(3),
    },
    gas_used_ratio: (hist.gasUsedRatio || []).map((x) => Number(Number(x).toFixed(4))),
    source: cfg.rpc,
  });
}

// 28. DexScreener Live Token/Pair Telemetry
export async function handleDexToken(params) {
  const address = (params.get("address") || "").trim();
  if (!address || address.length < 20 || address.length > 80) return jsonResp({ error: "invalid_token_address" }, 400);
  const r = await fetchJson(`https://api.dexscreener.com/latest/dex/tokens/${encodeURIComponent(address)}`);
  if (!r.data) return jsonResp({ error: "dexscreener_upstream_error", status: r.status }, 502);
  const pairs = (r.data.pairs || [])
    .sort((a, b) => (b.liquidity?.usd || 0) - (a.liquidity?.usd || 0))
    .slice(0, 10)
    .map((p) => ({
      chain_id: p.chainId,
      dex_id: p.dexId,
      pair_address: p.pairAddress,
      base_symbol: p.baseToken?.symbol,
      quote_symbol: p.quoteToken?.symbol,
      price_usd: p.priceUsd,
      liquidity_usd: p.liquidity?.usd || 0,
      volume_24h_usd: p.volume?.h24 || 0,
      price_change_24h: p.priceChange?.h24 ?? null,
      fdv: p.fdv ?? null,
    }));
  return jsonResp({ address, pair_count: pairs.length, pairs, source: "api.dexscreener.com" });
}

// 29. OpenChain 4-Byte Calldata Selector Decoder
export async function handleEvmDecode(params) {
  const raw = (params.get("selector") || params.get("data") || "").trim().toLowerCase();
  const hex = raw.startsWith("0x") ? raw : `0x${raw}`;
  if (!/^0x[0-9a-f]{8,}$/.test(hex)) return jsonResp({ error: "invalid_calldata_or_selector" }, 400);
  const selector = hex.slice(0, 10);
  const r = await fetchJson(`https://api.openchain.xyz/signature-database/v1/lookup?function=${selector}&filter=true`);
  if (!r.data?.ok) return jsonResp({ error: "openchain_upstream_error" }, 502);
  const matches = (r.data.result?.function?.[selector] || []).map((x) => ({ name: x.name, filtered: Boolean(x.filtered) }));
  return jsonResp({
    selector,
    data_bytes: (hex.length - 2) / 2,
    matches_count: matches.length,
    matches,
    source: "api.openchain.xyz",
  });
}

// 30. x402 Pre-Payment Safety Preflight Validator
export async function handleX402Preflight(params) {
  const target = normalizePublicUrl(params.get("url"));
  if (!target) return jsonResp({ error: "invalid_public_url" }, 400);
  const resp = await fetchWithTimeout(target, { method: "GET", redirect: "follow" });
  const prHeader = resp.headers.get("PAYMENT-REQUIRED") || resp.headers.get("payment-required");
  let headerDoc = null;
  if (prHeader) {
    try {
      headerDoc = JSON.parse(atob(prHeader.trim()));
    } catch {
      headerDoc = { parse_error: true };
    }
  }
  let bodyDoc = null;
  try {
    bodyDoc = await resp.json();
  } catch {
    bodyDoc = null;
  }
  const effective = headerDoc && !headerDoc.parse_error ? headerDoc : bodyDoc;
  const accepts = Array.isArray(effective?.accepts) ? effective.accepts : [];
  const warnings = [];
  if (resp.status !== 402) warnings.push(`expected_402_got_${resp.status}`);
  if (!prHeader) warnings.push("missing_payment_required_header");
  if (!bodyDoc || !Array.isArray(bodyDoc.accepts)) warnings.push("body_missing_accepts_array");
  const normalizedAccepts = accepts.map((a) => {
    const amt = String(a.amount || a.maxAmountRequired || "");
    if (amt.includes(".")) warnings.push("decimal_amount_instead_of_atomic");
    return {
      scheme: a.scheme,
      network: a.network,
      asset: a.asset,
      amount_atomic: amt,
      payTo: a.payTo,
      maxTimeoutSeconds: a.maxTimeoutSeconds,
    };
  });
  return jsonResp({
    url: target,
    http_status: resp.status,
    x402_valid: resp.status === 402 && normalizedAccepts.length > 0 && !warnings.includes("decimal_amount_instead_of_atomic"),
    x402_version: effective?.x402Version || null,
    accepts_count: normalizedAccepts.length,
    accepts: normalizedAccepts,
    warnings,
  });
}

// 31. On-Chain Base Mainnet USDC Settlement Receipt Verifier
const BASE_USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

export async function handleX402Receipt(params) {
  const txHash = (params.get("tx") || "").trim();
  if (!/^0x[0-9a-fA-F]{64}$/.test(txHash)) return jsonResp({ error: "invalid_tx_hash" }, 400);
  const receipt = await rpcCall("https://mainnet.base.org", "eth_getTransactionReceipt", [txHash]);
  if (!receipt) return jsonResp({ tx_hash: txHash, found: false, chain: "eip155:8453" }, 404);
  const usdcTransfers = (receipt.logs || [])
    .filter((l) => String(l.address || "").toLowerCase() === BASE_USDC && l.topics?.[0]?.toLowerCase() === TRANSFER_TOPIC && l.topics.length >= 3)
    .map((l) => ({
      from: "0x" + l.topics[1].slice(26),
      to: "0x" + l.topics[2].slice(26),
      amount_atomic: BigInt(l.data).toString(),
      amount_usdc: (Number(BigInt(l.data)) / 1e6).toFixed(6),
    }));
  return jsonResp({
    tx_hash: txHash,
    chain: "eip155:8453",
    found: true,
    success: receipt.status === "0x1",
    block_number: Number(BigInt(receipt.blockNumber)),
    block_hash: receipt.blockHash,
    usdc_transfer_count: usdcTransfers.length,
    usdc_transfers: usdcTransfers,
    source: "https://mainnet.base.org",
  });
}

// 32. Composite Whole-Job Agent: Complete Website Security, SEO, DNS, RDAP & AI-Readiness Audit ($0.05)
export async function handleAgentSiteAudit(params) {
  const targetUrl = normalizePublicUrl(params.get("url") || params.get("domain"));
  if (!targetUrl) return jsonResp({ error: "invalid_public_url" }, 400);
  const domain = new URL(targetUrl).hostname;
  const pUrl = new URLSearchParams({ url: targetUrl });
  const pDom = new URLSearchParams({ domain });

  const [headersR, seoR, techR, emailR, sitemapR, rdapR] = await Promise.all([
    handleWebHeaders(pUrl).then((r) => r.json()).catch((e) => ({ error: String(e) })),
    handleWebSeo(pUrl).then((r) => r.json()).catch((e) => ({ error: String(e) })),
    handleWebTech(pUrl).then((r) => r.json()).catch((e) => ({ error: String(e) })),
    handleDnsEmailAuth(pDom).then((r) => r.json()).catch((e) => ({ error: String(e) })),
    handleWebSitemap(pDom).then((r) => r.json()).catch((e) => ({ error: String(e) })),
    handleDnsRdap(pDom).then((r) => r.json()).catch((e) => ({ error: String(e) })),
  ]);

  const httpScore = Number(headersR?.score || 0);
  const emailScore = Number(emailR?.email_security_score || 0);
  const seoPenalty = Array.isArray(seoR?.issues) ? seoR.issues.length * 10 : 0;
  const overallScore = Math.max(0, Math.min(100, Math.round(httpScore * 0.4 + emailScore * 0.35 + Math.max(0, 100 - seoPenalty) * 0.25)));

  return jsonResp({
    target_url: targetUrl,
    domain,
    audited_at_utc: new Date().toISOString(),
    overall_score: overallScore,
    http_security: headersR,
    seo: seoR,
    tech_stack: techR,
    email_auth: emailR,
    agent_readiness: sitemapR,
    rdap: rdapR,
    disclaimer: "Passive public DNS and HTTP snapshot provided as-is without warranty.",
  });
}

// 33. Composite Whole-Job Agent: SEC EDGAR Company Financial Dossier ($0.05)
export async function handleAgentCompanyDossier(params) {
  const ticker = (params.get("ticker") || "").trim().toUpperCase();
  if (!ticker || ticker.length > 10) return jsonResp({ error: "invalid_ticker" }, 400);
  const p = new URLSearchParams({ ticker, limit: "15" });
  const [compResp, factsResp] = await Promise.all([handleSecCompany(p), handleSecFacts(p)]);
  if (!compResp.ok) return compResp;
  const company = await compResp.json();
  const facts = factsResp.ok ? await factsResp.json() : { metrics: {} };
  return jsonResp({
    ticker: company.ticker,
    cik: company.cik,
    name: company.name,
    sic: company.sic,
    sic_description: company.sic_description,
    fiscal_year_end: company.fiscal_year_end,
    generated_at_utc: new Date().toISOString(),
    recent_filings: company.filings,
    gaap_5yr_metrics: facts.metrics || {},
    source: "data.sec.gov",
    disclaimer: "Public-domain SEC EDGAR data formatted as-is. Informational only; not financial or legal advice.",
  });
}

// 34. Deterministic EVM Standard ABI Calldata Encoder (ERC-20 / ERC-4626 / WETH)
const ABI_PRESETS = {
  "transfer(address,uint256)": { selector: "0xa9059cbb", types: ["address", "uint256"] },
  "approve(address,uint256)": { selector: "0x095ea7b3", types: ["address", "uint256"] },
  "transferFrom(address,address,uint256)": { selector: "0x23b872dd", types: ["address", "address", "uint256"] },
  "balanceOf(address)": { selector: "0x70a08231", types: ["address"] },
  "allowance(address,address)": { selector: "0xdd62ed3e", types: ["address", "address"] },
  "deposit(uint256,address)": { selector: "0x6e553f65", types: ["uint256", "address"] },
  "withdraw(uint256)": { selector: "0x2e1a7d4d", types: ["uint256"] },
  "mint(address,uint256)": { selector: "0x40c10f19", types: ["address", "uint256"] },
  "burn(uint256)": { selector: "0x42966c68", types: ["uint256"] },
  "nonces(address)": { selector: "0x7ecebe00", types: ["address"] },
};

function encodeAbiWord(type, val) {
  const s = String(val ?? "").trim();
  if (type === "address") {
    if (!/^0x[0-9a-fA-F]{40}$/.test(s)) throw new Error(`invalid_address:${s}`);
    return s.slice(2).toLowerCase().padStart(64, "0");
  }
  if (type === "uint256") {
    const n = BigInt(s);
    if (n < 0n || n >= (1n << 256n)) throw new Error(`uint256_out_of_range:${s}`);
    return n.toString(16).padStart(64, "0");
  }
  if (type === "bool") {
    return (s === "true" || s === "1" ? "1" : "0").padStart(64, "0");
  }
  if (type === "bytes32") {
    if (!/^0x[0-9a-fA-F]{64}$/.test(s)) throw new Error(`invalid_bytes32:${s}`);
    return s.slice(2).toLowerCase();
  }
  throw new Error(`unsupported_type:${type}`);
}

export async function handleEvmEncode(params) {
  const fn = (params.get("fn") || params.get("signature") || "").trim();
  const customSel = (params.get("selector") || "").trim().toLowerCase();
  const typesRaw = (params.get("types") || "").trim();
  const argsRaw = (params.get("args") || "").trim();

  let selector;
  let types;
  if (ABI_PRESETS[fn]) {
    selector = ABI_PRESETS[fn].selector;
    types = ABI_PRESETS[fn].types;
  } else if (/^0x[0-9a-f]{8}$/.test(customSel) && typesRaw) {
    selector = customSel;
    types = typesRaw.split(",").map((x) => x.trim()).filter(Boolean);
  } else {
    return jsonResp({ error: "unsupported_fn", presets: Object.keys(ABI_PRESETS), custom_hint: "Pass selector=0x........&types=address,uint256&args=..." }, 400);
  }

  let args;
  try {
    args = argsRaw.startsWith("[") ? JSON.parse(argsRaw) : argsRaw ? argsRaw.split(",").map((x) => x.trim()) : [];
  } catch {
    return jsonResp({ error: "invalid_args_json" }, 400);
  }
  if (args.length !== types.length) {
    return jsonResp({ error: "arg_count_mismatch", expected: types.length, got: args.length, types }, 400);
  }
  try {
    const words = types.map((t, i) => encodeAbiWord(t, args[i]));
    const calldata = selector + words.join("");
    return jsonResp({
      fn: fn || null,
      selector,
      types,
      args,
      calldata,
      byte_length: (calldata.length - 2) / 2,
    });
  } catch (err) {
    return jsonResp({ error: String(err?.message || err) }, 400);
  }
}

export async function handleWeatherForecast(url) {
  const city = (url.searchParams.get("city") || url.searchParams.get("q") || "").trim();
  const zip = (url.searchParams.get("zip") || "").trim();
  const latRaw = (url.searchParams.get("lat") || "").trim();
  const lonRaw = (url.searchParams.get("lon") || "").trim();
  const daysRaw = Number(url.searchParams.get("days") || "7");
  const days = Number.isFinite(daysRaw) ? Math.min(16, Math.max(1, Math.trunc(daysRaw))) : 7;

  let lat = latRaw !== "" ? Number(latRaw) : NaN;
  let lon = lonRaw !== "" ? Number(lonRaw) : NaN;
  let location = null;

  if (!Number.isFinite(lat) || !Number.isFinite(lon)) {
    const query = city || zip;
    if (!query || query.length > 120) {
      return jsonResp({ error: "missing_location", hint: "Pass city=San+Francisco, zip=10001, or lat=...&lon=..." }, 400);
    }
    const geo = await fetchJson(
      `https://geocoding-api.open-meteo.com/v1/search?name=${encodeURIComponent(query)}&count=1&language=en&format=json`,
    );
    const hit = geo.data?.results?.[0];
    if (!hit) {
      return jsonResp({ error: "location_not_found", query }, 404);
    }
    lat = Number(hit.latitude);
    lon = Number(hit.longitude);
    location = {
      name: hit.name,
      admin1: hit.admin1 || null,
      country: hit.country || null,
      country_code: hit.country_code || null,
      latitude: lat,
      longitude: lon,
      timezone: hit.timezone || null,
    };
  } else {
    if (lat < -90 || lat > 90 || lon < -180 || lon > 180) {
      return jsonResp({ error: "invalid_coordinates" }, 400);
    }
    location = { name: null, latitude: lat, longitude: lon };
  }

  const forecastUrl =
    `https://api.open-meteo.com/v1/forecast?latitude=${encodeURIComponent(String(lat))}` +
    `&longitude=${encodeURIComponent(String(lon))}` +
    `&current=temperature_2m,relative_humidity_2m,apparent_temperature,precipitation,weather_code,wind_speed_10m` +
    `&daily=weather_code,temperature_2m_max,temperature_2m_min,precipitation_sum,precipitation_probability_max,wind_speed_10m_max` +
    `&timezone=auto&forecast_days=${days}`;
  const fc = await fetchJson(forecastUrl);
  if (!fc.data) {
    return jsonResp({ error: fc.error || "weather_upstream_failed" }, 502);
  }
  return jsonResp({
    location: { ...location, timezone: fc.data.timezone || location.timezone || null },
    units: {
      current: fc.data.current_units || {},
      daily: fc.data.daily_units || {},
    },
    current: fc.data.current || null,
    daily: fc.data.daily || null,
    source: "open-meteo",
  });
}
