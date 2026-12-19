# AgentIntel: Website to Markdown & AI Crawler / GEO Auditor

Convert public web pages into **clean Markdown** for LLMs, RAG pipelines and AI agents, or run an **SEO / GEO / AI-crawler readiness audit** on each page. Built by [Rolenod](https://rolenod.com).

## What it does

- **Markdown mode**: fetches each public URL and returns clean Markdown plus title, description, canonical URL, OpenGraph tags, JSON-LD structured data, links and word count. Scripts, styles, SVG and iframes are stripped.
- **Audit mode**: scores each page for SEO (title, meta description, canonical, H1, viewport, lang, OpenGraph, HTTPS) and AI-agent readiness (llms.txt, JSON-LD, robots.txt rules for GPTBot, OAI-SearchBot, ClaudeBot, PerplexityBot and Google-Extended). Returns a list of concrete issues.
- **Both**: runs the two modes for every URL.

Only public http/https pages are fetched. Private, internal and reserved addresses are blocked.

## Input

| Field | Type | Default | Description |
|---|---|---|---|
| `mode` | string | `markdown` | `markdown`, `audit` or `both` |
| `startUrls` | array | `[{"url": "https://rolenod.com"}]` | Public pages to process |
| `maxChars` | integer | 100000 | Max Markdown characters per page (500-200000) |
| `maxItems` | integer | 50 | Max URLs per run (1-500) |

```json
{
  "mode": "both",
  "startUrls": [{ "url": "https://example.com" }, { "url": "https://rolenod.com" }],
  "maxItems": 50
}
```

## Output (one dataset item per URL)

```json
{
  "url": "https://rolenod.com",
  "mode": "both",
  "ok": true,
  "finalUrl": "https://rolenod.com/",
  "title": "Rolenod — ...",
  "markdown": "# Rolenod — ...",
  "wordCount": 2841,
  "seoScore": 85,
  "aiAgentReadinessScore": 60,
  "audit": { "scores": { "seo": 85, "agentReadiness": 60 }, "issues": ["No /llms.txt file found"] }
}
```

Failed URLs are still saved with `"ok": false` and an `error` message, and are not charged.

## Pricing (Pay per event)

| Event | Price |
|---|---|
| Actor start | $0.005 |
| Page converted to Markdown | $0.004 |
| Page audit | $0.006 |

That is $4 per 1,000 Markdown pages and $6 per 1,000 audits. If your spending limit is reached, the run stops gracefully with a status message.

## Limitations

- Static HTML only: pages that render their content with JavaScript may return little Markdown.
- Respect the target site's terms and robots.txt.

Support: arnolddd@mail.grokbot.com


## Available Everywhere — Quick Links

- **RapidAPI Hub** (credit card, $0 free tier + $9/$29/$79 plans):
  - AgentIntel: https://rapidapi.com/rolenod/api/agentintel
  - DevIntel: https://rapidapi.com/rolenod/api/devintel
  - DataForge: https://rapidapi.com/rolenod/api/dataforge5
- **Apify Store:** https://apify.com/rolenod/apify-agentintel
- **Direct x402 pay-per-call** ($0.01–$0.75 USDC on Base): https://rolenod.com
- **x402 + MCP Monetization Starter Kit** ($19/$29): https://x402-starter-kit-fawn.vercel.app
