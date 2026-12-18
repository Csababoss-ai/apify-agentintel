import dns from "node:dns/promises";
import tls from "node:tls";
import * as cheerio from "cheerio";
import { extractText, getDocumentProxy, getMeta } from "unpdf";
import { safeFetch, validatePublicUrl, SsrfError } from "./ssrf.js";

function cleanWs(str) {
  return (str || "").replace(/\s+/g, " ").trim();
}

function htmlToMarkdown($, root) {
  const lines = [];
  function walk(node) {
    if (!node) return;
    if (node.type === "text") {
      const t = node.data.replace(/\s+/g, " ");
      if (t.trim()) lines.push(t);
      return;
    }
    if (node.type !== "tag") return;
    const tag = node.name.toLowerCase();
    if (["script", "style", "noscript", "svg", "iframe", "template", "canvas"].includes(tag)) return;

    if (/^h[1-6]$/.test(tag)) {
      const level = Number(tag[1]);
      const txt = cleanWs($(node).text());
      if (txt) lines.push(`\n${"#".repeat(level)} ${txt}\n`);
      return;
    }
    if (tag === "pre") {
      const code = $(node).text().trim();
      if (code) lines.push(`\n\`\`\`\n${code}\n\`\`\`\n`);
      return;
    }
    if (tag === "code") {
      const code = $(node).text().trim();
      if (code) lines.push(`\`${code}\``);
      return;
    }
    if (tag === "a") {
      const txt = cleanWs($(node).text());
      const href = $(node).attr("href");
      if (txt && href && !href.startsWith("javascript:")) {
        lines.push(`[${txt}](${href})`);
      } else if (txt) {
        lines.push(txt);
      }
      return;
    }
    if (tag === "li") {
      const txt = cleanWs($(node).text());
      if (txt) lines.push(`\n- ${txt}`);
      return;
    }
    if (tag === "blockquote") {
      const txt = cleanWs($(node).text());
      if (txt) lines.push(`\n> ${txt}\n`);
      return;
    }
    if (tag === "br") {
      lines.push("\n");
      return;
    }
    if (["p", "div", "section", "article", "tr", "hr"].includes(tag)) {
      if (tag === "hr") { lines.push("\n---\n"); return; }
      lines.push("\n");
      for (const child of node.children || []) walk(child);
      lines.push("\n");
      return;
    }
    for (const child of node.children || []) walk(child);
  }
  walk(root);
  return lines
    .join("")
    .replace(/[ \t]+\n/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

function extractMetadata($, finalUrl) {
  const meta = name =>
    $( `meta[name="${name}"]` ).attr("content") ||
    $( `meta[property="${name}"]` ).attr("content") ||
    null;

  const openGraph = {};
  $('meta[property^="og:"]').each((_, el) => {
    const prop = $(el).attr("property")?.replace(/^og:/, "");
    const val = $(el).attr("content");
    if (prop && val) openGraph[prop] = val;
  });

  const jsonLd = [];
  $('script[type="application/ld+json"]').each((_, el) => {
    try {
      const parsed = JSON.parse($(el).text());
      if (Array.isArray(parsed)) jsonLd.push(...parsed);
      else jsonLd.push(parsed);
    } catch {}
  });

  const canonicalRaw = $('link[rel="canonical"]').attr("href") || null;
  let canonical = canonicalRaw;
  if (canonicalRaw) {
    try { canonical = new URL(canonicalRaw, finalUrl).toString(); } catch {}
  }

  return {
    title: cleanWs($("title").first().text()) || openGraph.title || null,
    description: meta("description") || openGraph.description || null,
    author: meta("author") || meta("article:author") || null,
    publishedAt: meta("article:published_time") || meta("date") || $("time[datetime]").first().attr("datetime") || null,
    canonical,
    openGraph,
    jsonLd: jsonLd.slice(0, 10),
  };
}

export function parseHtmlToMarkdown(html, finalUrl, maxChars = 100_000) {
  const $ = cheerio.load(html);
  const metadata = extractMetadata($, finalUrl);

  const links = [];
  const seen = new Set();
  $("a[href]").each((_, el) => {
    if (links.length >= 50) return false;
    const rawHref = $(el).attr("href");
    if (!rawHref || rawHref.startsWith("#") || rawHref.startsWith("javascript:") || rawHref.startsWith("mailto:")) return;
    try {
      const abs = new URL(rawHref, finalUrl).toString();
      if (!seen.has(abs)) {
        seen.add(abs);
        links.push({ text: cleanWs($(el).text()).slice(0, 120), href: abs });
      }
    } catch {}
  });

  $("script, style, noscript, svg, iframe, template").remove();
  const mainEl = $("main").first()[0] || $("article").first()[0] || $("body").first()[0] || $.root()[0];
  if (mainEl === $("body").first()[0]) {
    $("nav, footer, aside").remove();
  }
  let markdown = htmlToMarkdown($, mainEl);
  const truncated = markdown.length > maxChars;
  if (truncated) markdown = markdown.slice(0, maxChars);
  const wordCount = markdown ? markdown.split(/\s+/).filter(Boolean).length : 0;

  return { ...metadata, markdown, truncated, wordCount, links };
}

export async function webMarkdown(url, { maxChars = 100_000 } = {}) {
  const capped = Math.min(200_000, Math.max(500, Number(maxChars) || 100_000));
  const res = await safeFetch(url, { maxBytes: 3 * 1024 * 1024, timeoutMs: 10_000 });
  const contentType = res.headers["content-type"] || "";
  const body = res.buffer.toString("utf8");
  if (contentType.includes("text/plain") || contentType.includes("text/markdown")) {
    const truncated = body.length > capped;
    const markdown = truncated ? body.slice(0, capped) : body;
    return {
      url, finalUrl: res.finalUrl, status: res.status, contentType, elapsedMs: res.elapsedMs,
      title: null, description: null, author: null, publishedAt: null, canonical: null,
      openGraph: {}, jsonLd: [], markdown, truncated,
      wordCount: markdown ? markdown.split(/\s+/).filter(Boolean).length : 0,
      links: [],
    };
  }
  const parsed = parseHtmlToMarkdown(body, res.finalUrl, capped);
  return {
    url, finalUrl: res.finalUrl, status: res.status, contentType, elapsedMs: res.elapsedMs,
    ...parsed,
  };
}

function inspectTls(hostname, timeoutMs = 5000) {
  return new Promise(resolve => {
    let settled = false;
    const done = val => { if (!settled) { settled = true; resolve(val); } };
    const socket = tls.connect({
      host: hostname,
      port: 443,
      servername: hostname,
      rejectUnauthorized: false,
    }, () => {
      try {
        const cert = socket.getPeerCertificate();
        const protocol = socket.getProtocol();
        const authorized = socket.authorized;
        socket.end();
        if (!cert || !Object.keys(cert).length) return done({ available: false });
        const validToDate = cert.valid_to ? new Date(cert.valid_to) : null;
        const daysUntilExpiry = validToDate ? Math.floor((validToDate.getTime() - Date.now()) / 86_400_000) : null;
        const san = (cert.subjectaltname || "").split(",").map(s => s.trim().replace(/^DNS:/, "")).filter(Boolean).slice(0, 30);
        done({
          available: true,
          authorized,
          protocol,
          subject: cert.subject?.CN || null,
          issuer: cert.issuer?.O || cert.issuer?.CN || null,
          validFrom: cert.valid_from || null,
          validTo: cert.valid_to || null,
          daysUntilExpiry,
          san,
        });
      } catch {
        socket.destroy();
        done({ available: false });
      }
    });
    socket.setTimeout(timeoutMs, () => { socket.destroy(); done({ available: false, error: "timeout" }); });
    socket.on("error", err => { socket.destroy(); done({ available: false, error: err.code || err.message }); });
  });
}

function detectTech(headers, html) {
  const signals = new Set();
  const h = k => (headers[k] || "").toLowerCase();
  if (h("server").includes("cloudflare") || headers["cf-ray"]) signals.add("Cloudflare");
  if (h("server").includes("vercel") || headers["x-vercel-id"]) signals.add("Vercel");
  if (h("server").includes("netlify") || headers["x-nf-request-id"]) signals.add("Netlify");
  if (h("server").includes("nginx")) signals.add("Nginx");
  if (h("server").includes("apache")) signals.add("Apache");
  if (h("x-powered-by").includes("next.js") || html.includes("__NEXT_DATA__")) signals.add("Next.js");
  if (h("x-powered-by").includes("express")) signals.add("Express");
  if (h("x-powered-by").includes("php")) signals.add("PHP");
  if (html.includes("wp-content/") || html.includes("WordPress")) signals.add("WordPress");
  if (html.includes("cdn.shopify.com") || headers["x-shopid"]) signals.add("Shopify");
  if (html.includes("astro-island")) signals.add("Astro");
  if (html.includes("__NUXT__")) signals.add("Nuxt");
  if (headers["x-github-request-id"] || h("server").includes("github.com")) signals.add("GitHub Pages");
  return [...signals];
}

const dnsCap = (p, ms) => ms ? Promise.race([p, new Promise(r => setTimeout(() => r([]), ms))]) : p;

export async function domainIntel(input, opts = {}) {
  const httpTimeout = opts.timeoutMs || 8000;
  const probeTimeout = opts.probeTimeoutMs || 4000;
  const tlsTimeout = opts.tlsTimeoutMs || 5000;
  const dnsMs = opts.dnsTimeoutMs || 0;
  if (typeof input !== "string" || !input.trim()) throw new SsrfError("Body must include domain or url");
  const normalized = /^https?:\/\//i.test(input.trim()) ? input.trim() : "https://" + input.trim();
  const validated = await validatePublicUrl(normalized);
  const host = validated.hostname;

  const safeDns = fn => dnsCap(fn().catch(() => []), dnsMs);
  const [a, aaaa, mx, ns, txt, dmarcTxt, tlsInfo, httpRes] = await Promise.all([
    safeDns(() => dns.resolve4(host)),
    safeDns(() => dns.resolve6(host)),
    safeDns(() => dns.resolveMx(host)),
    safeDns(() => dns.resolveNs(host)),
    safeDns(() => dns.resolveTxt(host).then(r => r.map(chunks => chunks.join("")))),
    safeDns(() => dns.resolveTxt("_dmarc." + host).then(r => r.map(chunks => chunks.join("")))),
    inspectTls(host, tlsTimeout),
    safeFetch(validated.url.toString(), { maxBytes: 1_500_000, timeoutMs: httpTimeout, maxRedirects: opts.maxRedirects ?? 5 }).catch(e => ({ error: e.message })),
  ]);

  const origin = httpRes.finalUrl ? new URL(httpRes.finalUrl).origin : `https://${host}`;
  const probeFile = path => safeFetch(origin + path, { method: "HEAD", timeoutMs: probeTimeout, maxBytes: 1024, maxRedirects: 3 })
    .then(r => ({ present: r.status >= 200 && r.status < 300, status: r.status }))
    .catch(() => ({ present: false, status: null }));

  const [robotsTxt, sitemapXml, llmsTxt] = await Promise.all([
    probeFile("/robots.txt"),
    probeFile("/sitemap.xml"),
    probeFile("/llms.txt"),
  ]);

  const headers = httpRes.headers || {};
  const html = httpRes.buffer ? httpRes.buffer.toString("utf8").slice(0, 150_000) : "";
  const securityHeaders = {
    strictTransportSecurity: headers["strict-transport-security"] || null,
    contentSecurityPolicy: headers["content-security-policy"] ? true : false,
    xFrameOptions: headers["x-frame-options"] || null,
    xContentTypeOptions: headers["x-content-type-options"] || null,
    referrerPolicy: headers["referrer-policy"] || null,
    permissionsPolicy: headers["permissions-policy"] ? true : false,
  };

  return {
    domain: host,
    dns: {
      a,
      aaaa,
      mx: mx.sort((x, y) => x.priority - y.priority),
      ns,
      txt: txt.slice(0, 20),
      spf: txt.find(t => t.toLowerCase().startsWith("v=spf1")) || null,
      dmarc: dmarcTxt.find(t => t.toLowerCase().startsWith("v=dmarc1")) || null,
    },
    tls: tlsInfo,
    http: httpRes.error ? { error: httpRes.error } : {
      finalUrl: httpRes.finalUrl,
      status: httpRes.status,
      elapsedMs: httpRes.elapsedMs,
      redirectChain: httpRes.redirectChain,
      server: headers["server"] || null,
      securityHeaders,
    },
    discoveryFiles: { robotsTxt, sitemapXml, llmsTxt },
    techSignals: detectTech(headers, html),
  };
}

export async function extractPdfBuffer(buffer, maxChars = 200_000) {
  if (!buffer || buffer.length < 5 || buffer.subarray(0, 5).toString("ascii") !== "%PDF-") {
    throw new SsrfError("URL did not return a valid PDF document (missing %PDF- header)", 422);
  }
  const uint8 = new Uint8Array(buffer.buffer, buffer.byteOffset, buffer.byteLength);
  const pdf = await getDocumentProxy(uint8);
  const [{ totalPages, text }, metaResult] = await Promise.all([
    extractText(pdf, { mergePages: true }),
    getMeta(pdf).catch(() => ({ info: {} })),
  ]);
  const cleaned = (text || "").replace(/\r\n/g, "\n").replace(/[ \t]+\n/g, "\n").trim();
  const truncated = cleaned.length > maxChars;
  const info = metaResult?.info || {};
  return {
    pageCount: totalPages,
    metadata: {
      title: info.Title || null,
      author: info.Author || null,
      subject: info.Subject || null,
      creator: info.Creator || null,
      producer: info.Producer || null,
    },
    text: truncated ? cleaned.slice(0, maxChars) : cleaned,
    truncated,
  };
}

export async function pdfExtract(url, { maxChars = 200_000 } = {}) {
  const capped = Math.min(200_000, Math.max(500, Number(maxChars) || 200_000));
  const res = await safeFetch(url, {
    maxBytes: 5 * 1024 * 1024,
    timeoutMs: 12_000,
    accept: "application/pdf,*/*;q=0.8",
  });
  const extracted = await extractPdfBuffer(res.buffer, capped);
  return {
    url,
    finalUrl: res.finalUrl,
    status: res.status,
    bytes: res.buffer.length,
    elapsedMs: res.elapsedMs,
    ...extracted,
  };
}

export function parseFeedXml(xml, limit = 50) {
  const maxItems = Math.min(100, Math.max(1, Number(limit) || 50));
  const $ = cheerio.load(xml, { xmlMode: true });

  if ($("urlset").length) {
    const items = [];
    $("urlset > url").each((_, el) => {
      if (items.length >= maxItems) return false;
      items.push({
        loc: cleanWs($(el).find("loc").first().text()) || null,
        lastmod: cleanWs($(el).find("lastmod").first().text()) || null,
        changefreq: cleanWs($(el).find("changefreq").first().text()) || null,
        priority: cleanWs($(el).find("priority").first().text()) || null,
      });
    });
    return { type: "sitemap", title: null, description: null, link: null, itemCount: items.length, items };
  }

  if ($("sitemapindex").length) {
    const items = [];
    $("sitemapindex > sitemap").each((_, el) => {
      if (items.length >= maxItems) return false;
      items.push({
        loc: cleanWs($(el).find("loc").first().text()) || null,
        lastmod: cleanWs($(el).find("lastmod").first().text()) || null,
      });
    });
    return { type: "sitemapindex", title: null, description: null, link: null, itemCount: items.length, items };
  }

  if ($("feed").length) {
    const feed = $("feed").first();
    const items = [];
    feed.find("entry").each((_, el) => {
      if (items.length >= maxItems) return false;
      const $e = $(el);
      const link = $e.find('link[rel="alternate"]').attr("href") || $e.find("link").first().attr("href") || null;
      const categories = [];
      $e.find("category").each((__, c) => {
        const term = $(c).attr("term") || cleanWs($(c).text());
        if (term) categories.push(term);
      });
      items.push({
        title: cleanWs($e.find("title").first().text()) || null,
        link,
        publishedAt: cleanWs($e.find("published").first().text() || $e.find("updated").first().text()) || null,
        author: cleanWs($e.find("author > name").first().text()) || null,
        summary: cleanWs($e.find("summary").first().text() || $e.find("content").first().text()).slice(0, 600) || null,
        categories,
      });
    });
    return {
      type: "atom",
      title: cleanWs(feed.children("title").first().text()) || null,
      description: cleanWs(feed.children("subtitle").first().text()) || null,
      link: feed.children('link[rel="alternate"]').attr("href") || feed.children("link").first().attr("href") || null,
      itemCount: items.length,
      items,
    };
  }

  if ($("rss").length || $("channel").length) {
    const ch = $("channel").first();
    const items = [];
    ch.find("item").each((_, el) => {
      if (items.length >= maxItems) return false;
      const $i = $(el);
      const categories = [];
      $i.find("category").each((__, c) => { const t = cleanWs($(c).text()); if (t) categories.push(t); });
      items.push({
        title: cleanWs($i.find("title").first().text()) || null,
        link: cleanWs($i.find("link").first().text()) || null,
        publishedAt: cleanWs($i.find("pubDate").first().text()) || null,
        author: cleanWs($i.find("author").first().text() || $i.find("dc\\:creator").first().text()) || null,
        summary: cleanWs($i.find("description").first().text()).replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim().slice(0, 600) || null,
        categories,
      });
    });
    return {
      type: "rss",
      title: cleanWs(ch.children("title").first().text()) || null,
      description: cleanWs(ch.children("description").first().text()) || null,
      link: cleanWs(ch.children("link").first().text()) || null,
      itemCount: items.length,
      items,
    };
  }

  throw new SsrfError("Document is not a recognized RSS, Atom, or XML Sitemap feed", 422);
}

export async function webFeed(url, { limit = 50 } = {}) {
  const res = await safeFetch(url, {
    maxBytes: 3 * 1024 * 1024,
    timeoutMs: 10_000,
    accept: "application/rss+xml,application/atom+xml,application/xml,text/xml,*/*;q=0.8",
  });
  const parsed = parseFeedXml(res.buffer.toString("utf8"), limit);
  return { url, finalUrl: res.finalUrl, status: res.status, elapsedMs: res.elapsedMs, ...parsed };
}

function parseAiRobotsRules(robotsText) {
  const bots = ["GPTBot", "OAI-SearchBot", "ClaudeBot", "PerplexityBot", "Google-Extended"];
  const result = {};
  for (const bot of bots) result[bot] = "allowed";
  if (!robotsText) return result;
  let currentAgents = [];
  for (const rawLine of robotsText.split(/\r?\n/)) {
    const line = rawLine.split("#")[0].trim();
    if (!line) { currentAgents = []; continue; }
    const idx = line.indexOf(":");
    if (idx === -1) continue;
    const key = line.slice(0, idx).trim().toLowerCase();
    const val = line.slice(idx + 1).trim();
    if (key === "user-agent") {
      currentAgents.push(val.toLowerCase());
    } else if (key === "disallow" && val === "/") {
      for (const bot of bots) {
        if (currentAgents.includes(bot.toLowerCase()) || currentAgents.includes("*")) {
          result[bot] = "disallowed";
        }
      }
    }
  }
  return result;
}

export async function webAudit(url, opts = {}) {
  const res = await safeFetch(url, { maxBytes: 2 * 1024 * 1024, timeoutMs: opts.timeoutMs || 10_000, maxRedirects: opts.maxRedirects ?? 5 });
  const origin = new URL(res.finalUrl).origin;

  const [robotsRes, llmsRes, x402Res] = await Promise.all([
    safeFetch(origin + "/robots.txt", { timeoutMs: opts.auxTimeoutMs || 4000, maxBytes: 200_000 }).catch(() => null),
    safeFetch(origin + "/llms.txt", { method: "HEAD", timeoutMs: opts.auxTimeoutMs || 4000, maxBytes: 1024 }).catch(() => null),
    safeFetch(origin + "/.well-known/x402", { method: "HEAD", timeoutMs: opts.auxTimeoutMs || 4000, maxBytes: 1024 }).catch(() => null),
  ]);

  const html = res.buffer.toString("utf8");
  const $ = cheerio.load(html);
  const meta = extractMetadata($, res.finalUrl);
  const robotsMeta = $('meta[name="robots"]').attr("content") || null;
  const viewport = $('meta[name="viewport"]').attr("content") || null;
  const lang = $("html").attr("lang") || null;

  const h1s = [];
  $("h1").each((_, el) => { const t = cleanWs($(el).text()); if (t) h1s.push(t.slice(0, 140)); });
  const headings = {
    h1Count: h1s.length,
    h1: h1s.slice(0, 5),
    h2Count: $("h2").length,
    h3Count: $("h3").length,
  };

  const jsonLdTypes = [];
  for (const item of meta.jsonLd) {
    if (item && item["@type"]) jsonLdTypes.push(item["@type"]);
    if (item && Array.isArray(item["@graph"])) {
      for (const g of item["@graph"]) if (g?.["@type"]) jsonLdTypes.push(g["@type"]);
    }
  }

  const robotsPresent = Boolean(robotsRes && robotsRes.status >= 200 && robotsRes.status < 300);
  const llmsPresent = Boolean(llmsRes && llmsRes.status >= 200 && llmsRes.status < 300);
  const x402Present = Boolean(x402Res && x402Res.status >= 200 && x402Res.status < 300);
  const aiCrawlers = parseAiRobotsRules(robotsPresent ? robotsRes.buffer.toString("utf8") : "");

  const issues = [];
  let seoScore = 100;
  if (!meta.title) { seoScore -= 20; issues.push("Missing <title> tag"); }
  else if (meta.title.length < 15 || meta.title.length > 65) { seoScore -= 5; issues.push(`Title length (${meta.title.length}) outside 15-65 chars`); }
  if (!meta.description) { seoScore -= 15; issues.push("Missing meta description"); }
  if (!meta.canonical) { seoScore -= 10; issues.push("Missing canonical link"); }
  if (h1s.length === 0) { seoScore -= 15; issues.push("Missing H1 heading"); }
  else if (h1s.length > 1) { seoScore -= 5; issues.push(`Multiple H1 headings (${h1s.length})`); }
  if (!viewport) { seoScore -= 10; issues.push("Missing viewport meta tag"); }
  if (!lang) { seoScore -= 5; issues.push("Missing html lang attribute"); }
  if (!meta.openGraph.title || !meta.openGraph.description) { seoScore -= 10; issues.push("Incomplete OpenGraph tags"); }
  if (!res.finalUrl.startsWith("https://")) { seoScore -= 10; issues.push("Not served over HTTPS"); }

  let agentScore = 100;
  if (!llmsPresent) { agentScore -= 25; issues.push("No /llms.txt file found"); }
  if (jsonLdTypes.length === 0) { agentScore -= 20; issues.push("No JSON-LD structured data found"); }
  const blockedBots = Object.entries(aiCrawlers).filter(([, v]) => v === "disallowed").map(([k]) => k);
  if (blockedBots.length > 0) { agentScore -= 10 * Math.min(3, blockedBots.length); issues.push("AI crawlers disallowed in robots.txt: " + blockedBots.join(", ")); }
  if (!robotsPresent) { agentScore -= 10; issues.push("Missing /robots.txt"); }

  return {
    url,
    finalUrl: res.finalUrl,
    status: res.status,
    https: res.finalUrl.startsWith("https://"),
    elapsedMs: res.elapsedMs,
    meta: {
      title: meta.title,
      titleLength: meta.title ? meta.title.length : 0,
      description: meta.description,
      descriptionLength: meta.description ? meta.description.length : 0,
      canonical: meta.canonical,
      robots: robotsMeta,
      viewport,
      lang,
    },
    openGraph: meta.openGraph,
    headings,
    structuredData: { jsonLdCount: meta.jsonLd.length, types: [...new Set(jsonLdTypes)] },
    agentReadiness: {
      robotsTxtPresent: robotsPresent,
      llmsTxtPresent: llmsPresent,
      x402WellKnownPresent: x402Present,
      aiCrawlers,
    },
    scores: {
      seo: Math.max(0, seoScore),
      agentReadiness: Math.max(0, agentScore),
    },
    issues,
  };
}
