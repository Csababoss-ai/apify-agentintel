// Premium multi-target endpoints: /v1/site/deep-report and /v1/domain/compare
import * as cheerio from "cheerio";
import { safeFetch, validatePublicUrl, SsrfError } from "./ssrf.js";
import { domainIntel, webAudit } from "./handlers.js";

const REQ_TIMEOUT = 3500;      // per-request timeout
const DNS_TIMEOUT = 3000;
export const TOTAL_BUDGET_MS = 9000;

function cleanWs(s) { return (s || "").replace(/\s+/g, " ").trim(); }

function withTimeout(promise, ms, fallback) {
  let t;
  return Promise.race([
    promise,
    new Promise(res => { t = setTimeout(() => res(fallback), ms); }),
  ]).finally(() => clearTimeout(t));
}

function normalizeTarget(input, field = "url") {
  if (typeof input !== "string" || !input.trim()) throw new SsrfError(`Missing or invalid ${field}`);
  const s = input.trim();
  if (/^[a-z][a-z0-9+.-]*:/i.test(s) && !/^https?:\/\//i.test(s)) throw new SsrfError("Only http and https URLs are allowed");
  return /^https?:\/\//i.test(s) ? s : "https://" + s;
}

const boundedIntel = target => withTimeout(
  domainIntel(target, { timeoutMs: REQ_TIMEOUT, probeTimeoutMs: REQ_TIMEOUT, tlsTimeoutMs: 3000, dnsTimeoutMs: DNS_TIMEOUT }).catch(e => ({ error: e.message })),
  DNS_TIMEOUT + REQ_TIMEOUT + REQ_TIMEOUT + 300,
  { error: "domain intel timed out" },
);

// ---------- Page-level analysis (pure, no network) ----------
export function analyzePage(html, finalUrl, status, elapsedMs) {
  const $ = cheerio.load(html || "");
  const title = cleanWs($("title").first().text()) || cleanWs($('meta[property="og:title"]').attr("content")) || null;
  const description = $('meta[name="description"]').attr("content") || $('meta[property="og:description"]').attr("content") || null;
  const canonical = $('link[rel="canonical"]').attr("href") || null;
  const viewport = $('meta[name="viewport"]').attr("content") || null;
  const lang = $("html").attr("lang") || null;
  const robotsMeta = $('meta[name="robots"]').attr("content") || null;
  const ogTitle = $('meta[property="og:title"]').attr("content") || null;
  const ogDesc = $('meta[property="og:description"]').attr("content") || null;

  const h1 = [];
  $("h1").each((_, el) => { const t = cleanWs($(el).text()); if (t) h1.push(t.slice(0, 140)); });
  const h2 = [];
  $("h2").each((_, el) => { const t = cleanWs($(el).text()); if (t && h2.length < 10) h2.push(t.slice(0, 140)); });

  const jsonLdTypes = [];
  $('script[type="application/ld+json"]').each((_, el) => {
    try {
      const parsed = JSON.parse($(el).text());
      const items = Array.isArray(parsed) ? parsed : [parsed];
      for (const it of items) {
        if (it?.["@type"]) jsonLdTypes.push(...[].concat(it["@type"]));
        if (Array.isArray(it?.["@graph"])) for (const g of it["@graph"]) if (g?.["@type"]) jsonLdTypes.push(...[].concat(g["@type"]));
      }
    } catch {}
  });

  const links = [];
  $("a[href]").each((_, el) => {
    const href = $(el).attr("href");
    if (!href || /^(#|javascript:|mailto:|tel:)/i.test(href)) return;
    try { links.push({ href: new URL(href, finalUrl).toString(), text: cleanWs($(el).text()).slice(0, 80), inNav: $(el).parents("nav, header").length > 0 }); } catch {}
  });

  const imgs = $("img");
  let imgsNoAlt = 0;
  imgs.each((_, el) => { if (!cleanWs($(el).attr("alt"))) imgsNoAlt++; });

  $("script, style, noscript, svg, template").remove();
  const text = cleanWs($("body").text() || $.root().text());
  const wordCount = text ? text.split(/\s+/).filter(Boolean).length : 0;

  const issues = [];
  let seo = 100;
  if (!title) { seo -= 20; issues.push("Missing <title>"); }
  else if (title.length < 15 || title.length > 65) { seo -= 5; issues.push(`Title length (${title.length}) outside 15-65 chars`); }
  if (!description) { seo -= 15; issues.push("Missing meta description"); }
  if (!canonical) { seo -= 10; issues.push("Missing canonical link"); }
  if (h1.length === 0) { seo -= 15; issues.push("Missing H1"); }
  else if (h1.length > 1) { seo -= 5; issues.push(`Multiple H1 (${h1.length})`); }
  if (!viewport) { seo -= 10; issues.push("Missing viewport meta"); }
  if (!lang) { seo -= 5; issues.push("Missing html lang attribute"); }
  if (!ogTitle || !ogDesc) { seo -= 10; issues.push("Incomplete OpenGraph tags"); }
  if (!finalUrl.startsWith("https://")) { seo -= 10; issues.push("Not served over HTTPS"); }
  if (robotsMeta && /noindex/i.test(robotsMeta)) { issues.push("Page is marked noindex"); }
  if (imgs.length > 0 && imgsNoAlt / imgs.length > 0.5) { seo -= 5; issues.push(`${imgsNoAlt}/${imgs.length} images missing alt text`); }
  if (wordCount < 150) { seo -= 5; issues.push(`Thin content (${wordCount} words)`); }

  return {
    url: finalUrl,
    status,
    elapsedMs,
    title,
    description: description ? cleanWs(description).slice(0, 300) : null,
    wordCount,
    headings: { h1Count: h1.length, h1: h1.slice(0, 3), h2Count: $("h2").length, h2 },
    jsonLdTypes: [...new Set(jsonLdTypes)].slice(0, 15),
    canonical,
    lang,
    robotsMeta,
    images: { total: imgs.length, missingAlt: imgsNoAlt },
    seoScore: Math.max(0, seo),
    issues,
    _links: links,
  };
}

const PRIORITY = [
  [/pric|plans/i, 100], [/docs|documentation|developers?/i, 90], [/about|company/i, 80],
  [/features?|product|solutions?/i, 75], [/blog|news|articles?/i, 60], [/faq|help|support/i, 50],
  [/contact/i, 40], [/api/i, 35],
];
const SKIP_EXT = /\.(pdf|jpe?g|png|gif|svg|webp|zip|mp4|mp3|css|js|ico|xml|json|txt)$/i;

export function rankInternalPages(candidates, origin, exclude) {
  const host = new URL(origin).hostname.replace(/^www\./, "");
  const seen = new Set([exclude, exclude?.replace(/\/$/, "")]);
  const out = [];
  for (const c of candidates) {
    let u;
    try { u = new URL(c.href, origin); } catch { continue; }
    if (!/^https?:$/.test(u.protocol)) continue;
    if (u.hostname.replace(/^www\./, "") !== host) continue;
    if (SKIP_EXT.test(u.pathname)) continue;
    u.hash = "";
    const key = u.toString().replace(/\/$/, "");
    if (seen.has(key) || seen.has(u.toString()) || u.pathname === "/") continue;
    seen.add(key);
    const hay = u.pathname + " " + (c.text || "");
    let score = 0;
    for (const [re, w] of PRIORITY) if (re.test(hay)) score = Math.max(score, w);
    if (c.inNav) score += 10;
    const depth = u.pathname.split("/").filter(Boolean).length;
    score -= Math.max(0, depth - 1) * 5;
    out.push({ url: u.toString(), score, order: out.length });
  }
  return out.sort((a, b) => b.score - a.score || a.order - b.order).map(x => x.url);
}

function parseSitemapLocs(xml) {
  const locs = [];
  const re = /<loc>\s*(?:<!\[CDATA\[)?\s*([^<\]\s]+)\s*(?:\]\]>)?\s*<\/loc>/gi;
  let m;
  while ((m = re.exec(xml)) && locs.length < 500) locs.push(m[1].trim());
  return { locs, isIndex: /<sitemapindex/i.test(xml) };
}

async function fetchPage(url) {
  const t0 = Date.now();
  try {
    const res = await safeFetch(url, { maxBytes: 1_500_000, timeoutMs: REQ_TIMEOUT, maxRedirects: 3 });
    const ct = res.headers["content-type"] || "";
    if (ct && !/html|xhtml|text\/plain/i.test(ct)) {
      return { url, status: res.status, error: "Non-HTML content-type: " + ct.split(";")[0] };
    }
    return analyzePage(res.buffer.toString("utf8"), res.finalUrl, res.status, res.elapsedMs);
  } catch (e) {
    return { url, status: null, error: e.message, elapsedMs: Date.now() - t0 };
  }
}

function stripPrivate(p) { const { _links, ...rest } = p; return rest; }

function securityHeaderScore(sh) {
  if (!sh) return 0;
  const checks = [sh.strictTransportSecurity, sh.contentSecurityPolicy, sh.xFrameOptions, sh.xContentTypeOptions, sh.referrerPolicy, sh.permissionsPolicy];
  return Math.round((checks.filter(Boolean).length / checks.length) * 100);
}

function summarizeIntel(intel) {
  if (!intel || intel.error) return { error: intel?.error || "unavailable" };
  return {
    domain: intel.domain,
    dns: { a: intel.dns.a, aaaa: intel.dns.aaaa, mxCount: intel.dns.mx.length, ns: intel.dns.ns, spf: intel.dns.spf, dmarc: intel.dns.dmarc },
    emailSecurity: {
      spf: Boolean(intel.dns.spf),
      dmarc: Boolean(intel.dns.dmarc),
      dmarcPolicy: intel.dns.dmarc ? (intel.dns.dmarc.match(/p=(\w+)/i)?.[1] || null) : null,
      mx: intel.dns.mx.length > 0,
    },
    tls: intel.tls,
    http: intel.http,
    securityHeaderScore: securityHeaderScore(intel.http?.securityHeaders),
    discoveryFiles: intel.discoveryFiles,
    techSignals: intel.techSignals,
  };
}

async function siteFiles(origin) {
  const get = (p, maxBytes = 200_000) => safeFetch(origin + p, { timeoutMs: REQ_TIMEOUT, maxBytes, maxRedirects: 2 }).catch(() => null);
  const [robots, llms, x402] = await Promise.all([get("/robots.txt"), get("/llms.txt", 100_000), get("/.well-known/x402", 50_000)]);
  const ok = r => Boolean(r && r.status >= 200 && r.status < 300);
  const llmsOk = ok(llms) && !/text\/html/i.test(llms.headers["content-type"] || "");
  return {
    robotsTxtPresent: ok(robots),
    robotsText: ok(robots) ? robots.buffer.toString("utf8") : "",
    llmsTxtPresent: llmsOk,
    x402WellKnownPresent: ok(x402) && !/text\/html/i.test(x402.headers["content-type"] || ""),
  };
}

const AI_BOTS = ["GPTBot", "OAI-SearchBot", "ClaudeBot", "PerplexityBot", "Google-Extended"];
export function aiCrawlerPolicy(robotsText) {
  const result = {};
  for (const b of AI_BOTS) result[b] = "allowed";
  let agents = [];
  for (const raw of (robotsText || "").split(/\r?\n/)) {
    const line = raw.split("#")[0].trim();
    if (!line) { agents = []; continue; }
    const i = line.indexOf(":");
    if (i === -1) continue;
    const k = line.slice(0, i).trim().toLowerCase();
    const v = line.slice(i + 1).trim();
    if (k === "user-agent") agents.push(v.toLowerCase());
    else if (k === "disallow" && v === "/") {
      for (const b of AI_BOTS) if (agents.includes(b.toLowerCase()) || agents.includes("*")) result[b] = "disallowed";
    }
  }
  return result;
}

function agentScoreFrom(files, policy, pages) {
  const issues = [];
  let s = 100;
  if (!files.llmsTxtPresent) { s -= 25; issues.push("No /llms.txt file (add one describing the site for AI agents)"); }
  const withLd = pages.filter(p => p.jsonLdTypes?.length).length;
  if (pages.length && withLd === 0) { s -= 20; issues.push("No JSON-LD structured data on any crawled page"); }
  else if (pages.length && withLd < pages.length / 2) { s -= 10; issues.push(`JSON-LD present on only ${withLd}/${pages.length} crawled pages`); }
  const blocked = Object.entries(policy).filter(([, v]) => v === "disallowed").map(([k]) => k);
  if (blocked.length) { s -= 10 * Math.min(3, blocked.length); issues.push("AI crawlers disallowed in robots.txt: " + blocked.join(", ")); }
  if (!files.robotsTxtPresent) { s -= 10; issues.push("Missing /robots.txt"); }
  return { score: Math.max(0, s), issues, blocked };
}

// ---------- POST /v1/site/deep-report ----------
export async function siteDeepReport(body = {}) {
  const started = Date.now();
  const target = normalizeTarget(body.url ?? body.domain);
  let maxPages = Number(body.max_pages ?? body.maxPages ?? 6);
  if (!Number.isFinite(maxPages)) maxPages = 6;
  maxPages = Math.min(8, Math.max(1, Math.floor(maxPages)));
  const validated = await validatePublicUrl(target);

  const intelP = boundedIntel(validated.url.toString());
  const home = await fetchPage(validated.url.toString());
  if (home.error && home.status === null) {
    // homepage unreachable: still return intel if possible
  }
  const finalHome = home.url && !home.error ? home.url : (home.url || validated.url.toString());
  const origin = new URL(finalHome).origin;

  const filesP = siteFiles(origin);
  let sitemapUrls = [];
  if (maxPages > 1) {
    const sm = await withTimeout(
      safeFetch(origin + "/sitemap.xml", { timeoutMs: 2500, maxBytes: 1_000_000, maxRedirects: 2 }).catch(() => null),
      2700, null);
    if (sm && sm.status >= 200 && sm.status < 300) {
      const parsed = parseSitemapLocs(sm.buffer.toString("utf8"));
      if (parsed.isIndex && parsed.locs[0]) {
        const child = await withTimeout(safeFetch(parsed.locs[0], { timeoutMs: 2000, maxBytes: 1_000_000, maxRedirects: 2 }).catch(() => null), 2200, null);
        if (child && child.status >= 200 && child.status < 300) sitemapUrls = parseSitemapLocs(child.buffer.toString("utf8")).locs;
      } else sitemapUrls = parsed.locs;
    }
  }

  const candidates = [
    ...(home._links || []),
    ...sitemapUrls.map(href => ({ href, text: "", inNav: false })),
  ];
  const ranked = rankInternalPages(candidates, origin, finalHome);
  const toFetch = ranked.slice(0, Math.max(0, maxPages - 1));

  const remaining = Math.max(1500, TOTAL_BUDGET_MS - (Date.now() - started) - 300);
  const pageTimeout = Math.min(REQ_TIMEOUT + 500, remaining);
  const [subs, files, intel] = await Promise.all([
    Promise.all(toFetch.map(u => withTimeout(fetchPage(u), pageTimeout, { url: u, status: null, error: "timed out" }))),
    withTimeout(filesP, pageTimeout, { robotsTxtPresent: false, robotsText: "", llmsTxtPresent: false, x402WellKnownPresent: false }),
    intelP,
  ]);

  const pages = [home, ...subs].filter(p => !p.error);
  const failed = [home, ...subs].filter(p => p.error).map(p => ({ url: p.url, status: p.status, error: p.error }));
  const policy = aiCrawlerPolicy(files.robotsText);
  const agent = agentScoreFrom(files, policy, pages);
  const avgSeo = pages.length ? Math.round(pages.reduce((a, p) => a + p.seoScore, 0) / pages.length) : 0;
  const intelSummary = summarizeIntel(intel);

  // prioritized fixes
  const fixes = [];
  const issueCount = {};
  for (const p of pages) for (const i of p.issues) {
    const k = i.replace(/\(\d+.*?\)/g, "").trim();
    issueCount[k] = issueCount[k] || { count: 0, pages: [] };
    issueCount[k].count++;
    if (issueCount[k].pages.length < 5) issueCount[k].pages.push(p.url);
  }
  const weight = k => /Missing <title>|Missing meta description|Missing H1/.test(k) ? 3 : /canonical|OpenGraph|HTTPS/.test(k) ? 2 : 1;
  for (const [k, v] of Object.entries(issueCount)) {
    fixes.push({ priority: v.count * weight(k) >= pages.length * 2 ? "high" : v.count > 1 ? "medium" : "low", issue: k, affectedPages: v.count, examples: v.pages });
  }
  for (const i of agent.issues) fixes.push({ priority: /llms|JSON-LD/.test(i) ? "high" : "medium", issue: i, affectedPages: "site" });
  if (intelSummary.emailSecurity && !intelSummary.emailSecurity.spf) fixes.push({ priority: "medium", issue: "No SPF record (email spoofing risk)", affectedPages: "domain" });
  if (intelSummary.emailSecurity && !intelSummary.emailSecurity.dmarc) fixes.push({ priority: "medium", issue: "No DMARC record", affectedPages: "domain" });
  if (intelSummary.securityHeaderScore !== undefined && intelSummary.securityHeaderScore < 50) fixes.push({ priority: "medium", issue: `Weak security headers (${intelSummary.securityHeaderScore}/100)`, affectedPages: "domain" });
  if (intelSummary.tls?.daysUntilExpiry != null && intelSummary.tls.daysUntilExpiry < 21) fixes.push({ priority: "high", issue: `TLS certificate expires in ${intelSummary.tls.daysUntilExpiry} days`, affectedPages: "domain" });
  const order = { high: 0, medium: 1, low: 2 };
  fixes.sort((a, b) => order[a.priority] - order[b.priority]);

  const overall = Math.round(avgSeo * 0.5 + agent.score * 0.5);
  return {
    report: "site-deep-report",
    target: validated.url.toString(),
    origin,
    generatedAt: new Date().toISOString(),
    elapsedMs: Date.now() - started,
    executiveSummary: {
      pagesAnalyzed: pages.length,
      pagesFailed: failed.length,
      overallScore: overall,
      seoScore: avgSeo,
      agentReadinessScore: agent.score,
      securityHeaderScore: intelSummary.securityHeaderScore ?? null,
      topFixes: fixes.slice(0, 5).map(f => f.issue),
      headline: `${intelSummary.domain || origin}: overall ${overall}/100 (SEO ${avgSeo}, AI-agent readiness ${agent.score}) across ${pages.length} page(s); ${fixes.filter(f => f.priority === "high").length} high-priority fix(es).`,
    },
    scores: { overall, seo: avgSeo, agentReadiness: agent.score, scale: "0-100" },
    domainPosture: intelSummary,
    siteDiscovery: {
      robotsTxtPresent: files.robotsTxtPresent,
      llmsTxtPresent: files.llmsTxtPresent,
      x402WellKnownPresent: files.x402WellKnownPresent,
      aiCrawlers: policy,
      sitemapUrlsFound: sitemapUrls.length,
      candidateInternalPages: ranked.length,
    },
    pages: pages.map(stripPrivate),
    failedPages: failed,
    fixes: fixes.slice(0, 25),
  };
}

// ---------- POST /v1/domain/compare ----------
export async function domainCompare(body = {}) {
  const started = Date.now();
  const list = body.domains ?? body.urls;
  if (!Array.isArray(list)) throw new SsrfError('Body must be JSON {"domains": ["a.com", "b.com"]} with 2 to 5 domains');
  const cleaned = [...new Set(list.map(d => (typeof d === "string" ? d.trim() : d)))];
  if (cleaned.length < 2 || cleaned.length > 5) throw new SsrfError("Provide between 2 and 5 distinct domains");
  const targets = [];
  for (const d of cleaned) {
    const url = normalizeTarget(d, "domain");
    const v = await validatePublicUrl(url);
    targets.push({ input: d, url: v.url.toString(), host: v.hostname });
  }

  const results = await Promise.all(targets.map(async t => {
    const [intel, audit] = await Promise.all([
      boundedIntel(t.url),
      withTimeout(webAudit(t.url, { timeoutMs: REQ_TIMEOUT, auxTimeoutMs: REQ_TIMEOUT }).catch(e => ({ error: e.message })), REQ_TIMEOUT * 2 + 300, { error: "audit timed out" }),
    ]);
    return { t, intel, audit };
  }));

  const matrix = results.map(({ t, intel, audit }) => {
    const s = summarizeIntel(intel);
    const a = audit && !audit.error ? audit : null;
    const policy = a?.agentReadiness?.aiCrawlers || null;
    const blocked = policy ? Object.entries(policy).filter(([, v]) => v === "disallowed").map(([k]) => k) : [];
    return {
      domain: s.domain || t.host,
      input: t.input,
      reachable: Boolean(a) || Boolean(s.http && !s.http.error),
      errors: [intel?.error, audit?.error].filter(Boolean),
      emailSecurity: s.emailSecurity || null,
      spfRecord: s.dns?.spf || null,
      dmarcRecord: s.dns?.dmarc || null,
      tls: s.tls ? { available: s.tls.available, authorized: s.tls.authorized ?? null, protocol: s.tls.protocol || null, issuer: s.tls.issuer || null, daysUntilExpiry: s.tls.daysUntilExpiry ?? null } : null,
      securityHeaderScore: s.securityHeaderScore ?? null,
      securityHeaders: s.http?.securityHeaders || null,
      techStack: s.techSignals || [],
      seoScore: a?.scores?.seo ?? null,
      geoAgentReadinessScore: a?.scores?.agentReadiness ?? null,
      aiCrawlerPolicy: policy,
      aiCrawlersBlocked: blocked,
      llmsTxt: a ? a.agentReadiness.llmsTxtPresent : (s.discoveryFiles?.llmsTxt?.present ?? null),
      x402Support: a ? a.agentReadiness.x402WellKnownPresent : null,
      robotsTxt: a ? a.agentReadiness.robotsTxtPresent : (s.discoveryFiles?.robotsTxt?.present ?? null),
      jsonLdTypes: a?.structuredData?.types || [],
      title: a?.meta?.title || null,
      responseLatencyMs: a?.elapsedMs ?? s.http?.elapsedMs ?? null,
      issues: a?.issues || [],
    };
  });

  const winner = (key, dir = "max", filter = () => true) => {
    const vals = matrix.filter(r => typeof r[key] === "number" && filter(r));
    if (!vals.length) return null;
    const best = vals.reduce((b, r) => (dir === "max" ? r[key] > b[key] : r[key] < b[key]) ? r : b);
    const tied = vals.filter(r => r[key] === best[key]).map(r => r.domain);
    return { winner: tied.length > 1 ? tied : best.domain, value: best[key] };
  };
  const emailPts = r => r.emailSecurity ? (r.emailSecurity.spf ? 1 : 0) + (r.emailSecurity.dmarc ? 1 : 0) + (r.emailSecurity.mx ? 1 : 0) : null;
  for (const r of matrix) r.emailSecurityPoints = emailPts(r);

  const winners = {
    seo: winner("seoScore"),
    geoAgentReadiness: winner("geoAgentReadinessScore"),
    securityHeaders: winner("securityHeaderScore"),
    emailSecurity: winner("emailSecurityPoints"),
    fastestResponse: winner("responseLatencyMs", "min"),
    mostAiCrawlerFriendly: (() => {
      const vals = matrix.filter(r => r.aiCrawlerPolicy);
      if (!vals.length) return null;
      const min = Math.min(...vals.map(r => r.aiCrawlersBlocked.length));
      const w = vals.filter(r => r.aiCrawlersBlocked.length === min).map(r => r.domain);
      return { winner: w.length > 1 ? w : w[0], blockedCount: min };
    })(),
  };

  for (const r of matrix) {
    const parts = [r.seoScore, r.geoAgentReadinessScore, r.securityHeaderScore].filter(v => typeof v === "number");
    r.compositeScore = parts.length ? Math.round(parts.reduce((a, b) => a + b, 0) / parts.length) : null;
  }
  const rankedDomains = [...matrix].filter(r => r.compositeScore != null).sort((a, b) => b.compositeScore - a.compositeScore).map(r => ({ domain: r.domain, compositeScore: r.compositeScore }));
  const top = rankedDomains[0];

  return {
    report: "domain-compare",
    generatedAt: new Date().toISOString(),
    elapsedMs: Date.now() - started,
    domainsCompared: matrix.length,
    matrix,
    categoryWinners: winners,
    ranking: rankedDomains,
    summary: top
      ? `${top.domain} leads overall (${top.compositeScore}/100 composite of SEO, AI-agent readiness, and security headers). ` +
        (winners.seo ? `Best SEO: ${[].concat(winners.seo.winner).join(", ")}. ` : "") +
        (winners.geoAgentReadiness ? `Best AI-agent readiness: ${[].concat(winners.geoAgentReadiness.winner).join(", ")}. ` : "") +
        (winners.fastestResponse ? `Fastest response: ${[].concat(winners.fastestResponse.winner).join(", ")}.` : "")
      : "None of the domains could be audited.",
  };
}
