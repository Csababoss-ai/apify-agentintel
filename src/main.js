// AgentIntel Apify Actor: Website -> Markdown & SEO/GEO/AI-crawler auditor.
// Runs the same extraction code as the AgentIntel x402 API (copied into ./lib), fully inside the Actor,
// so no x402 payment or call to the Vercel API is needed. Pay-Per-Event charging via Actor.charge().
import { Actor, log } from "apify";
import { webMarkdown, webAudit } from "./lib/handlers.js";

const EVENTS = { markdown: "markdown-page", audit: "audit-page" };

function normalizeUrls(startUrls) {
  const out = [];
  for (const item of Array.isArray(startUrls) ? startUrls : []) {
    const u = typeof item === "string" ? item : item && typeof item.url === "string" ? item.url : null;
    if (u && /^https?:\/\//i.test(u.trim())) out.push(u.trim());
  }
  return [...new Set(out)];
}

await Actor.init();
try {
  const input = (await Actor.getInput()) || {};
  const mode = ["markdown", "audit", "both"].includes(input.mode) ? input.mode : "markdown";
  const maxChars = Math.min(200000, Math.max(500, Number(input.maxChars) || 100000));
  const maxItems = Math.min(500, Math.max(1, Number(input.maxItems) || 50));
  const urls = normalizeUrls(input.startUrls).slice(0, maxItems);

  if (urls.length === 0) {
    await Actor.setStatusMessage("No valid http/https URLs in startUrls.", { isTerminal: true });
    await Actor.exit();
  }
  await Actor.charge({ eventName: "apify-actor-start" }).catch(() => {});

  let ok = 0, failed = 0, limitHit = false;
  for (const url of urls) {
    if (limitHit) break;
    const row = { url, mode, ok: false };
    const modes = mode === "both" ? ["markdown", "audit"] : [mode];
    for (const m of modes) {
      try {
        if (m === "markdown") {
          const r = await webMarkdown(url, { maxChars });
          Object.assign(row, { finalUrl: r.finalUrl, status: r.status, title: r.title, description: r.description, canonical: r.canonical, openGraph: r.openGraph, jsonLd: r.jsonLd, markdown: r.markdown, wordCount: r.wordCount, links: r.links, truncated: r.truncated });
        } else {
          const a = await webAudit(url);
          row.finalUrl ??= a.finalUrl;
          row.audit = a;
          row.seoScore = a.scores?.seo ?? a.seoScore ?? null;
          row.aiAgentReadinessScore = a.scores?.agentReadiness ?? null;
        }
        row.ok = true;
        // Charge only successful work. If the user's spending limit is reached, stop gracefully.
        const charge = await Actor.charge({ eventName: EVENTS[m] }).catch(err => { log.warning("charge failed: " + err?.message); return null; });
        if (charge && charge.eventChargeLimitReached) { limitHit = true; break; }
      } catch (err) {
        row.error = (row.error ? row.error + "; " : "") + m + ": " + (err?.message || String(err));
      }
    }
    row.ok ? ok++ : failed++;
    await Actor.pushData(row);
  }
  await Actor.setStatusMessage("Done: " + ok + " ok, " + failed + " failed" + (limitHit ? " (stopped: spending limit reached)" : "") + ".", { isTerminal: true });
} finally {
  await Actor.exit();
}
