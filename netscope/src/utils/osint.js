// ─── Real OSINT — uses self-hosted API when VITE_API_URL is set, falls back to direct ──

import { PORTS } from "../data/datasets.js";

const API = import.meta.env.VITE_API_URL?.replace(/\/$/, "") || null;

function timedFetch(url, ms = 10000, opts = {}, externalSignal = null) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), ms);
  if (externalSignal) {
    externalSignal.addEventListener("abort", () => ctrl.abort(), { once: true });
  }
  return fetch(url, { ...opts, signal: ctrl.signal })
    .then(r => { clearTimeout(timer); return r; })
    .catch(e => { clearTimeout(timer); throw e; });
}

// ── Shodan InternetDB ────────────────────────────────────────────────────────
// Free · No key · HTTPS · CORS open
// Returns: { cpes, hostnames, ip, ports, tags, vulns }
export async function shodanLookup(ip, signal) {
  try {
    const r = await timedFetch(`https://internetdb.shodan.io/${ip}`, 10000, {}, signal);
    if (r.status === 404) return { ports: [], vulns: [], cpes: [], hostnames: [], tags: [] };
    if (!r.ok) return null;
    return r.json();
  } catch { return null; }
}

// ── ipinfo.io ────────────────────────────────────────────────────────────────
// Free 50k req/month · No key · HTTPS · CORS open
// Returns: { city, region, country, org, hostname, loc:"lat,lng", ... }
export async function ipinfoLookup(ip, signal) {
  try {
    const r = await timedFetch(`https://ipinfo.io/${ip}/json`, 10000, {}, signal);
    if (!r.ok) return null;
    const d = await r.json();
    return d.bogon ? null : d;
  } catch { return null; }
}

// ── AlienVault OTX ───────────────────────────────────────────────────────────
// Free · No key needed · CORS open
export async function otxIPLookup(ip, signal) {
  try {
    const r = await timedFetch(
      `https://otx.alienvault.com/api/v1/indicators/IPv4/${ip}/general`, 12000, {}, signal
    );
    if (!r.ok) return null;
    const d = await r.json();
    return {
      pulseCount:  d.pulse_info?.count  ?? 0,
      reputation:  d.reputation         ?? 0,
      asn:         d.asn                ?? null,
      city:        d.city               ?? null,
      country:     d.country_name       ?? null,
      countryCode: d.country_code       ?? null,
      lat:         d.latitude           ?? null,
      lng:         d.longitude          ?? null,
    };
  } catch { return null; }
}

// ── AlienVault OTX — Domain ──────────────────────────────────────────────────
export async function otxDomainLookup(domain) {
  try {
    const r = await timedFetch(
      `https://otx.alienvault.com/api/v1/indicators/domain/${domain}/general`, 12000
    );
    if (!r.ok) return null;
    const d = await r.json();
    return { pulseCount: d.pulse_info?.count ?? 0, malwareCount: d.malware_families?.length ?? 0 };
  } catch { return null; }
}

// ── AlienVault OTX — Passive DNS ─────────────────────────────────────────────
export async function otxPassiveDNS(domain) {
  try {
    const r = await timedFetch(
      `https://otx.alienvault.com/api/v1/indicators/domain/${domain}/passive_dns`, 12000
    );
    if (!r.ok) return [];
    const d = await r.json();
    return (d.passive_dns || [])
      .map(e => e.hostname)
      .filter(h => h && h.endsWith(domain) && !h.startsWith("*"));
  } catch { return []; }
}

// ── HackerTarget hostsearch ──────────────────────────────────────────────────
export async function hackerTargetHostSearch(domain) {
  try {
    const proxy = `https://api.allorigins.win/get?url=${encodeURIComponent(`https://api.hackertarget.com/hostsearch/?q=${domain}`)}`;
    const r = await timedFetch(proxy, 14000);
    if (!r.ok) return [];
    const { contents } = await r.json();
    if (!contents || contents.includes("API count exceeded")) return [];
    return contents.split("\n").filter(Boolean)
      .map(l => l.split(",")[0].trim())
      .filter(h => h.includes(".") && h.endsWith(domain));
  } catch { return []; }
}

// ── Cloudflare DoH — Real DNS ────────────────────────────────────────────────
export async function dnsLookup(domain, type = "A") {
  try {
    const r = await timedFetch(
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=${type}`,
      8000,
      { headers: { Accept: "application/dns-json" } }
    );
    if (!r.ok) return [];
    const d = await r.json();
    return (d.Answer || []).map(rec => ({ name: rec.name, data: rec.data, ttl: rec.TTL, type }));
  } catch { return []; }
}

export async function dnsLookupAll(domain) {
  const types = ["A", "AAAA", "MX", "TXT", "NS", "CNAME"];
  const results = await Promise.all(types.map(t => dnsLookup(domain, t)));
  const out = {};
  types.forEach((t, i) => { out[t] = results[i]; });
  return out;
}

// ── NVD CVE — Real CVSS ──────────────────────────────────────────────────────
export async function nvdCVELookup(cveId) {
  try {
    const r = await timedFetch(
      `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${cveId}`, 10000
    );
    if (!r.ok) return null;
    const d = await r.json();
    const cve = d.vulnerabilities?.[0]?.cve;
    if (!cve) return null;
    const desc = cve.descriptions?.find(x => x.lang === "en")?.value || "";
    const m = cve.metrics?.cvssMetricV31?.[0] || cve.metrics?.cvssMetricV30?.[0] || cve.metrics?.cvssMetricV2?.[0];
    return { id: cveId, desc, score: m?.cvssData?.baseScore ?? null, sev: m?.cvssData?.baseSeverity ?? null };
  } catch { return null; }
}

// ── CVE enrichment (async, call after initial render) ───────────────────────
export async function enrichVulnsNVD(vulns) {
  const enriched = [...vulns];
  await Promise.all(
    vulns.filter(v => v.id.startsWith("CVE-")).slice(0, 5).map(async v => {
      const real = await nvdCVELookup(v.id);
      if (real?.score) {
        const idx = enriched.findIndex(x => x.id === v.id);
        if (idx !== -1) enriched[idx] = {
          ...enriched[idx],
          s: real.score,
          sev: real.sev || enriched[idx].sev,
          desc: real.desc || enriched[idx].desc,
          nvdEnriched: true,
        };
      }
    })
  );
  return enriched;
}

// ── Internal helpers ─────────────────────────────────────────────────────────
function mapPorts(shodanPorts = [], cpes = []) {
  return shodanPorts.map(port => {
    const info = PORTS[String(port)] || { n: "unknown", r: "medium", cat: "other" };
    const cpe  = cpes.find(c => c) || "";
    return { port, n: info.n, r: info.r, cat: info.cat, banner: cpe ? cpe.replace("cpe:/", "") : `${info.n} / port ${port}` };
  });
}

function mapVulns(ids = []) {
  return ids.slice(0, 15).map(id => {
    const num = parseInt((id.split("-")[2] || "0").replace(/\D/g, ""), 10);
    const score = num > 55000 ? 8.5 : num > 35000 ? 7.2 : 6.0;
    const sev   = score >= 9 ? "CRITICAL" : score >= 7 ? "HIGH" : score >= 4 ? "MEDIUM" : "LOW";
    return { id, name: id, desc: "Detectado vía Shodan InternetDB — datos NVD cargando...", s: score, sev };
  });
}

function inferDevice(cpes = [], ports = []) {
  const c = cpes.join(" ").toLowerCase();
  if (/nginx|apache|iis|caddy|lighttpd/.test(c))  return { type: "Web Server",      icon: "🌐", os: c.match(/nginx|apache|iis|caddy|lighttpd/)?.[0] || "httpd" };
  if (/windows/.test(c))                           return { type: "Windows Server",  icon: "🪟", os: "Windows" };
  if (/linux/.test(c))                             return { type: "Linux Server",    icon: "🐧", os: "Linux" };
  if (/cisco|juniper|mikrotik/.test(c))            return { type: "Network Device",  icon: "🔌", os: c.match(/cisco|juniper|mikrotik/)?.[0] };
  if (ports.includes(3306) || ports.includes(5432) || ports.includes(27017)) return { type: "Database", icon: "🗄", os: "DB Service" };
  if (ports.includes(25) || ports.includes(587))   return { type: "Mail Server",     icon: "📧", os: "SMTP" };
  if (ports.includes(3389))                        return { type: "RDP Server",      icon: "🖥", os: "Windows RDP" };
  if (ports.includes(22) && ports.length <= 2)     return { type: "SSH Host",        icon: "🔒", os: "OpenSSH" };
  return { type: "Unknown Host", icon: "💻", os: "Unknown" };
}

function calcScore(ports = [], vulns = [], tags = []) {
  let s = 100;
  s -= vulns.filter(v => v.sev === "CRITICAL").length * 15;
  s -= vulns.filter(v => v.sev === "HIGH").length * 8;
  s -= vulns.filter(v => v.sev === "MEDIUM").length * 3;
  s -= ports.filter(p => p.r === "critical").length * 8;
  s -= ports.filter(p => p.r === "high").length * 4;
  s -= Math.max(0, ports.length - 5) * 2;
  if (tags.includes("honeypot")) s -= 30;
  return Math.max(0, Math.min(100, Math.round(s)));
}

function isPrivateIP(ip) {
  return /^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|127\.|::1$|fc|fd)/.test(ip);
}

// ── Combined IP Scan ─────────────────────────────────────────────────────────
export async function scanIPReal(ip, { signal } = {}) {
  if (isPrivateIP(ip)) throw new Error("IP privada — sin datos OSINT disponibles");

  // Use self-hosted API when configured (server-side, no CORS, nmap capable)
  if (API) {
    try {
      const r = await timedFetch(`${API}/ip/${ip}`, 20000, {}, signal);
      if (r.ok) {
        const d = await r.json();
        const openPorts = mapPorts(d.ports, d.cpes);
        const vulns     = mapVulns(d.vulns);
        return {
          ip,
          cc:           d.country,
          country:      d.country,
          city:         d.city,
          lat:          d.lat,
          lng:          d.lng,
          org:          d.org || "Unknown",
          hostname:     d.hostname,
          hostnames:    d.hostnames || [],
          dev:          inferDevice(d.cpes, d.ports),
          open:         openPorts,
          vulns,
          score:        calcScore(openPorts, vulns, d.tags || []),
          honeypot:     (d.tags || []).includes("honeypot"),
          uptime:       "Live",
          lastSeen:     new Date(),
          ssl:          null,
          asn:          d.asn,
          tags:         d.tags || [],
          cpes:         d.cpes || [],
          threatPulses: d.threatPulses ?? 0,
          isReal:       true,
          ts:           Date.now(),
        };
      }
    } catch { /* fall through to direct APIs */ }
  }

  const [shodan, ipinfo, otx] = await Promise.all([
    shodanLookup(ip, signal),
    ipinfoLookup(ip, signal),
    otxIPLookup(ip, signal),
  ]);

  const cc  = ipinfo?.country || otx?.countryCode || "??";
  const loc = ipinfo?.loc?.split(",").map(Number) || [otx?.lat ?? 0, otx?.lng ?? 0];
  const org = ipinfo?.org?.replace(/^AS\d+\s+/, "") || otx?.asn || "Unknown";

  const openPorts = mapPorts(shodan?.ports, shodan?.cpes);
  const vulns     = mapVulns(shodan?.vulns);
  const tags      = shodan?.tags || [];
  const hostnames = [...new Set([...(shodan?.hostnames || []), ...(ipinfo?.hostname ? [ipinfo.hostname] : [])])];

  return {
    ip,
    cc,
    country:      ipinfo?.country || otx?.country || "Unknown",
    city:         ipinfo?.city    || otx?.city    || null,
    lat:          loc[0],
    lng:          loc[1],
    org,
    hostname:     hostnames[0] || null,
    hostnames,
    dev:          inferDevice(shodan?.cpes, shodan?.ports),
    open:         openPorts,
    vulns,
    score:        calcScore(openPorts, vulns, tags),
    honeypot:     tags.includes("honeypot"),
    uptime:       "Live",
    lastSeen:     new Date(),
    ssl:          null,
    asn:          ipinfo?.org || null,
    tags,
    cpes:         shodan?.cpes || [],
    threatPulses: otx?.pulseCount ?? 0,
    isReal:       true,
    ts:           Date.now(),
  };
}

// ── DNS via self-hosted API ───────────────────────────────────────────────────
export async function dnsLookupAllAPI(domain) {
  if (!API) return dnsLookupAll(domain);
  try {
    const r = await timedFetch(`${API}/dns/${domain}`, 15000);
    if (r.ok) {
      const d = await r.json();
      return d.records || {};
    }
  } catch {}
  return dnsLookupAll(domain);
}

// ── Subdomain enumeration via self-hosted API (3 sources, server-side) ───────
export async function subdomainEnumAPI(domain) {
  if (!API) return [];
  try {
    const r = await timedFetch(`${API}/subdomains/${domain}`, 25000);
    if (r.ok) {
      const d = await r.json();
      return d.subdomains || [];
    }
  } catch {}
  return [];
}

// ── HTTP Headers via self-hosted API ─────────────────────────────────────────
export async function headersCheckAPI(url) {
  if (!API) return null;
  try {
    const r = await timedFetch(`${API}/headers?url=${encodeURIComponent(url)}`, 12000);
    if (r.ok) {
      const d = await r.json();
      return d;
    }
  } catch {}
  return null;
}
