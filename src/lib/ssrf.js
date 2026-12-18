import dns from "node:dns/promises";
import net from "node:net";

const BLOCKED_HOSTNAMES = new Set(["localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"]);
const BLOCKED_SUFFIXES = [".localhost", ".local", ".internal", ".home.arpa", ".lan"];
const DEFAULT_UA = "AgentIntelBot/1.0 (+https://agentintel-x402-api.vercel.app)";

export class SsrfError extends Error {
  constructor(message, statusCode = 400) {
    super(message);
    this.name = "SsrfError";
    this.statusCode = statusCode;
  }
}

function ipv4ToInt(ip) {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some(p => !Number.isInteger(p) || p < 0 || p > 255)) return null;
  return (((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0);
}

function inCidr4(ipInt, baseIp, prefix) {
  const baseInt = ipv4ToInt(baseIp);
  const mask = prefix === 0 ? 0 : (~((1 << (32 - prefix)) - 1)) >>> 0;
  return (ipInt & mask) === (baseInt & mask);
}

const BLOCKED_IPV4_CIDRS = [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.0.0.0", 24],
  ["192.0.2.0", 24],
  ["192.168.0.0", 16],
  ["198.18.0.0", 15],
  ["198.51.100.0", 24],
  ["203.0.113.0", 24],
  ["224.0.0.0", 4],
  ["240.0.0.0", 4],
];

export function isBlockedIp(ip) {
  if (!ip || typeof ip !== "string") return true;
  const clean = ip.trim().toLowerCase().replace(/^\[/, "").replace(/\]$/, "").split("%")[0];
  const ver = net.isIP(clean);
  if (ver === 4) {
    const intVal = ipv4ToInt(clean);
    if (intVal === null) return true;
    return BLOCKED_IPV4_CIDRS.some(([base, prefix]) => inCidr4(intVal, base, prefix));
  }
  if (ver === 6) {
    if (clean === "::" || clean === "::1") return true;
    // IPv4-mapped IPv6 ::ffff:a.b.c.d or ::ffff:xxxx:xxxx
    const v4Mapped = clean.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (v4Mapped) return isBlockedIp(v4Mapped[1]);
    const v4MappedHex = clean.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (v4MappedHex) {
      const hi = parseInt(v4MappedHex[1], 16);
      const lo = parseInt(v4MappedHex[2], 16);
      return isBlockedIp(`${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`);
    }
    // Expand first hextet
    const first = clean.split(":")[0];
    const firstVal = first ? parseInt(first, 16) : 0;
    if ((firstVal & 0xfe00) === 0xfc00) return true; // fc00::/7 (ULA)
    if ((firstVal & 0xffc0) === 0xfe80) return true; // fe80::/10 (link-local)
    if ((firstVal & 0xff00) === 0xff00) return true; // ff00::/8 (multicast)
    if (clean.startsWith("64:ff9b::")) return true; // NAT64 well-known prefix
    return false;
  }
  return true;
}

export function isBlockedHostname(hostname) {
  const h = hostname.trim().toLowerCase().replace(/\.$/, "");
  if (!h) return true;
  if (BLOCKED_HOSTNAMES.has(h)) return true;
  if (BLOCKED_SUFFIXES.some(s => h.endsWith(s))) return true;
  // Block single-label non-IP hostnames (e.g. "metadata", "redis", "internal")
  const bare = h.replace(/^\[/, "").replace(/\]$/, "");
  if (!net.isIP(bare) && !bare.includes(".")) return true;
  return false;
}

export async function validatePublicUrl(rawUrl, { skipDns = false } = {}) {
  if (typeof rawUrl !== "string" || rawUrl.trim().length === 0) {
    throw new SsrfError("Missing or invalid URL");
  }
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new SsrfError("Invalid URL syntax");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new SsrfError("Only http and https URLs are allowed");
  }
  if (parsed.username || parsed.password) {
    throw new SsrfError("Credentials in URL are not allowed");
  }
  const hostname = parsed.hostname.toLowerCase();
  const bareHost = hostname.replace(/^\[/, "").replace(/\]$/, "");
  if (isBlockedHostname(hostname)) {
    throw new SsrfError("Blocked hostname: " + hostname);
  }
  if (net.isIP(bareHost)) {
    if (isBlockedIp(bareHost)) throw new SsrfError("Blocked IP address: " + bareHost);
    return { url: parsed, hostname: bareHost, ips: [bareHost] };
  }
  if (skipDns) {
    return { url: parsed, hostname: bareHost, ips: [] };
  }
  let records;
  try {
    records = await dns.lookup(bareHost, { all: true });
  } catch {
    throw new SsrfError("Could not resolve hostname: " + bareHost, 422);
  }
  if (!records || records.length === 0) {
    throw new SsrfError("No DNS records found for: " + bareHost, 422);
  }
  const ips = records.map(r => r.address);
  for (const ip of ips) {
    if (isBlockedIp(ip)) {
      throw new SsrfError("Hostname resolves to blocked private/reserved IP: " + bareHost);
    }
  }
  return { url: parsed, hostname: bareHost, ips };
}

async function readBodyCapped(response, maxBytes) {
  if (!response.body) return Buffer.alloc(0);
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new SsrfError(`Response exceeds max allowed size of ${maxBytes} bytes`, 413);
      }
      chunks.push(Buffer.from(value));
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks, total);
}

export async function safeFetch(rawUrl, options = {}) {
  const {
    maxBytes = 3 * 1024 * 1024,
    timeoutMs = 10_000,
    maxRedirects = 5,
    accept = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    method = "GET",
  } = options;

  let currentUrl = rawUrl;
  const redirectChain = [];
  const start = Date.now();

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const validated = await validatePublicUrl(currentUrl);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    let res;
    try {
      res = await fetch(validated.url.toString(), {
        method,
        redirect: "manual",
        signal: controller.signal,
        headers: {
          "User-Agent": DEFAULT_UA,
          "Accept": accept,
          "Accept-Language": "en-US,en;q=0.9",
        },
      });
    } catch (err) {
      clearTimeout(timer);
      if (err?.name === "AbortError") {
        throw new SsrfError(`Upstream request timed out after ${timeoutMs}ms`, 504);
      }
      throw new SsrfError("Upstream fetch failed: " + (err?.message || "network error"), 502);
    }

    const location = res.headers.get("location");
    if (res.status >= 300 && res.status < 400 && location) {
      clearTimeout(timer);
      try { await res.body?.cancel(); } catch {}
      const nextUrl = new URL(location, validated.url).toString();
      redirectChain.push({ url: validated.url.toString(), status: res.status, location: nextUrl });
      if (hop === maxRedirects) {
        throw new SsrfError("Too many redirects (max " + maxRedirects + ")", 502);
      }
      currentUrl = nextUrl;
      continue;
    }

    try {
      const contentLength = parseInt(res.headers.get("content-length") || "", 10);
      if (!Number.isNaN(contentLength) && contentLength > maxBytes) {
        try { await res.body?.cancel(); } catch {}
        throw new SsrfError(`Response Content-Length (${contentLength}) exceeds max ${maxBytes} bytes`, 413);
      }
      const buffer = method === "HEAD" ? Buffer.alloc(0) : await readBodyCapped(res, maxBytes);
      clearTimeout(timer);
      const headers = {};
      res.headers.forEach((v, k) => { headers[k.toLowerCase()] = v; });
      return {
        url: rawUrl,
        finalUrl: validated.url.toString(),
        status: res.status,
        headers,
        buffer,
        redirectChain,
        elapsedMs: Date.now() - start,
        resolvedIps: validated.ips,
      };
    } catch (err) {
      clearTimeout(timer);
      throw err;
    }
  }
}
