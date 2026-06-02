// ─── OSINT / Web Recon Engine ────────────────────────────────────────────────
// Browser-based: todas las peticiones van por proxy CORS.
// Proxy primario: allorigins.win → Fallback: corsproxy.io
// APIs con CORS nativo: crt.sh (usada directamente).

const PROXIES = [
  { url: "https://api.allorigins.win/get?url=", type: "allorigins" },
  { url: "https://corsproxy.io/?",              type: "raw" },
];

async function proxyGet(targetUrl, timeoutMs = 10000) {
  let lastErr = null;
  for (const proxy of PROXIES) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(proxy.url + encodeURIComponent(targetUrl), { signal: controller.signal });
      clearTimeout(timer);
      if (!res.ok) throw new Error(`Proxy ${res.status}`);
      if (proxy.type === "allorigins") {
        const json = await res.json();
        return { contents: json.contents || "", httpCode: json.status?.http_code ?? 200 };
      } else {
        const contents = await res.text();
        return { contents, httpCode: res.status };
      }
    } catch (e) {
      clearTimeout(timer);
      lastErr = e;
    }
  }
  throw lastErr || new Error("All proxies failed: " + targetUrl);
}

// ─── Subdomain Discovery — multi-source ─────────────────────────────────────
export async function discoverSubdomains(domain, onSource) {
  const subs = new Set();

  // Source 1: crt.sh (Certificate Transparency)
  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 20000);
    const r = await fetch(`https://crt.sh/?q=%.${domain}&output=json`, { signal: ctrl.signal });
    clearTimeout(timer);
    if (r.ok) {
      const data = await r.json();
      let added = 0;
      for (const e of data) {
        for (const name of e.name_value.split(/[\n,]/)) {
          const n = name.trim().replace(/^\*\./, "");
          if (n.endsWith(`.${domain}`) && n !== domain && !subs.has(n)) { subs.add(n); added++; }
        }
      }
      onSource?.("crt.sh", added);
    }
  } catch {}

  // Source 2: HackerTarget hostsearch (via proxy)
  try {
    const proxy = `https://api.allorigins.win/get?url=${encodeURIComponent(`https://api.hackertarget.com/hostsearch/?q=${domain}`)}`;
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 14000);
    const r = await fetch(proxy, { signal: ctrl.signal });
    clearTimeout(timer);
    if (r.ok) {
      const { contents } = await r.json();
      if (contents && !contents.includes("API count exceeded")) {
        let added = 0;
        contents.split("\n").filter(Boolean).forEach(l => {
          const h = l.split(",")[0].trim();
          if (h.endsWith(`.${domain}`) && !subs.has(h)) { subs.add(h); added++; }
        });
        onSource?.("HackerTarget", added);
      }
    }
  } catch {}

  // Source 3: AlienVault OTX passive DNS
  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 14000);
    const r = await fetch(`https://otx.alienvault.com/api/v1/indicators/domain/${domain}/passive_dns`, { signal: ctrl.signal });
    clearTimeout(timer);
    if (r.ok) {
      const d = await r.json();
      let added = 0;
      (d.passive_dns || []).forEach(e => {
        const h = e.hostname;
        if (h && h.endsWith(`.${domain}`) && !h.startsWith("*") && !subs.has(h)) { subs.add(h); added++; }
      });
      onSource?.("OTX", added);
    }
  } catch {}

  return [...subs].sort();
}

// ─── DNS Records (Cloudflare DoH) ────────────────────────────────────────────
export async function fetchDNSRecords(domain) {
  const types = ["A", "AAAA", "MX", "TXT", "NS"];
  const results = await Promise.all(types.map(async type => {
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 8000);
      const r = await fetch(
        `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=${type}`,
        { signal: ctrl.signal, headers: { Accept: "application/dns-json" } }
      );
      clearTimeout(timer);
      if (!r.ok) return [type, []];
      const d = await r.json();
      return [type, (d.Answer || []).map(rec => ({ data: rec.data, ttl: rec.TTL }))];
    } catch { return [type, []]; }
  }));
  return Object.fromEntries(results);
}

// ─── HTTP Headers (HackerTarget) ─────────────────────────────────────────────
export async function fetchHTTPHeaders(domain) {
  try {
    const { contents } = await proxyGet(`https://api.hackertarget.com/httpheaders/?q=https://${domain}`, 12000);
    if (!contents || contents.includes("API count exceeded")) return null;
    return contents;
  } catch { return null; }
}

// ─── Robots.txt ──────────────────────────────────────────────────────────────
export async function fetchRobots(domain) {
  try {
    const { contents, httpCode } = await proxyGet(`https://${domain}/robots.txt`);
    if (httpCode >= 400 || !contents) return { found: false, raw: "", disallowed: [], sitemaps: [] };
    const disallowed = [...contents.matchAll(/^Disallow:\s*(.+)/gm)].map(m => m[1].trim()).filter(Boolean);
    const sitemaps   = [...contents.matchAll(/^Sitemap:\s*(.+)/gm)].map(m => m[1].trim()).filter(Boolean);
    return { found: true, raw: contents, disallowed, sitemaps };
  } catch {
    return { found: false, raw: "", disallowed: [], sitemaps: [] };
  }
}

// ─── Sitemap ─────────────────────────────────────────────────────────────────
export async function fetchSitemap(url) {
  try {
    const { contents, httpCode } = await proxyGet(url);
    if (httpCode >= 400 || !contents) return [];
    return [...contents.matchAll(/<loc>([^<]+)<\/loc>/gi)].map(m => m[1].trim());
  } catch { return []; }
}

// ─── Tech Detection ───────────────────────────────────────────────────────────
function detectTech(html) {
  const checks = [
    [/wp-content\//i,"WordPress"],[/__NEXT_DATA__/i,"Next.js"],[/nuxt/i,"Nuxt.js"],
    [/data-reactroot/i,"React"],[/ng-version/i,"Angular"],[/vue\.js|vue\.min\.js/i,"Vue.js"],
    [/jquery[\.\-]/i,"jQuery"],[/bootstrap\.min/i,"Bootstrap"],[/tailwind/i,"Tailwind CSS"],
    [/laravel_session/i,"Laravel"],[/django/i,"Django"],[/shopify/i,"Shopify"],
    [/gatsby/i,"Gatsby"],[/svelte/i,"Svelte"],[/astro/i,"Astro"],[/cloudflare/i,"Cloudflare"],
  ];
  return [...new Set(checks.filter(([re]) => re.test(html)).map(([,n]) => n))];
}

// ─── Page Crawl ───────────────────────────────────────────────────────────────
export async function crawlPage(url) {
  const base = new URL(url);
  const { contents: html, httpCode } = await proxyGet(url, 12000);
  if (!html) throw new Error(`Sin contenido (HTTP ${httpCode})`);

  const links = new Set();
  for (const [, href] of html.matchAll(/href=["']([^"'#][^"']*)/gi)) {
    try { links.add(new URL(href, base).href); } catch { /* skip */ }
  }
  const emails = new Set(html.match(/[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}/g) || []);
  const title = html.match(/<title[^>]*>([^<]{1,200})<\/title>/i)?.[1]?.trim() || "";
  const descMatch =
    html.match(/<meta[^>]+name=["']description["'][^>]+content=["']([^"']{1,300})["']/i) ||
    html.match(/<meta[^>]+content=["']([^"']{1,300})["'][^>]+name=["']description["']/i);
  const description = descMatch?.[1]?.trim() || "";
  const techs = detectTech(html);
  const isInternal = l => { try { return new URL(l).hostname === base.hostname; } catch { return false; } };
  const allLinks = [...links];

  // Extract JS bundle URLs and scrape API endpoints from them
  const jsSrcs = [];
  for (const [, src] of html.matchAll(/<script[^>]+src=["']([^"']+)["']/gi)) {
    try {
      const jsUrl = new URL(src, base).href;
      if (jsUrl.startsWith(base.origin) && !/analytics|gtag|recaptcha|maps\.google/.test(src)) jsSrcs.push(jsUrl);
    } catch {}
  }
  const jsEndpoints = new Set();
  for (const jsUrl of jsSrcs.slice(0, 4)) {
    try {
      const { contents: js } = await proxyGet(jsUrl, 8000);
      for (const [, path] of js.matchAll(/["'`](\/(?:api|v\d+|graphql|auth|user|account|login|session|oauth)[^"'`\s\n]{2,80})["'`]/g)) {
        if (!path.includes("//") && !path.includes("*") && !path.includes("..")) jsEndpoints.add(path);
      }
    } catch {}
  }

  return {
    title, description, techs,
    emails: [...emails],
    internalLinks: allLinks.filter(isInternal),
    externalLinks: allLinks.filter(l => !isInternal(l)),
    jsEndpoints: [...jsEndpoints],
    httpCode, _html: html,
  };
}

// ─── File Extension Patterns ──────────────────────────────────────────────────
export const FILE_PATTERNS = {
  documents: /\.(pdf|doc|docx|xls|xlsx|ppt|pptx|odt|ods|rtf|txt|csv)(\?|$)/i,
  archives:  /\.(zip|rar|tar|gz|7z|bz2|tgz|war|jar)(\?|$)/i,
  databases: /\.(sql|db|sqlite|mdb|dump|bak|backup)(\?|$)/i,
  code:      /\.(php|py|rb|js|ts|jsx|tsx|java|go|sh|bash|ps1|asp|aspx)(\?|$)/i,
  config:    /\.(env|ini|conf|config|yml|yaml|toml|properties)(\?|$)/i,
  media:     /\.(mp4|mp3|avi|mov|mkv|jpg|jpeg|png|gif|svg|webp)(\?|$)/i,
  data:      /\.(json|xml|csv|tsv|ndjson)(\?|$)/i,
};

// ─── Deep Crawler ─────────────────────────────────────────────────────────────
export async function deepCrawl(startUrl, { maxPages = 15, maxDepth = 2, onProgress, abortSignal } = {}) {
  const base = new URL(startUrl);
  const visited = new Map();
  const queue = [{ url: startUrl, depth: 0 }];
  const allEmails = new Set();
  const allFiles = [];
  const errors = [];

  while (queue.length > 0 && visited.size < maxPages) {
    if (abortSignal?.aborted) break;
    const { url, depth } = queue.shift();
    const key = url.split("#")[0].split("?")[0];
    if (visited.has(key)) continue;
    visited.set(key, null);
    onProgress?.(visited.size, maxPages, url, depth);

    try {
      const page = await crawlPage(url);
      visited.set(key, { url, depth, ...page });
      page.emails.forEach(e => allEmails.add(e));
      const all = [...page.internalLinks, ...page.externalLinks];
      for (const link of all) {
        for (const [type, re] of Object.entries(FILE_PATTERNS)) {
          if (re.test(link)) { allFiles.push({ url: link, type }); break; }
        }
      }
      if (depth < maxDepth) {
        for (const link of page.internalLinks) {
          const k2 = link.split("#")[0].split("?")[0];
          if (!visited.has(k2) && k2.startsWith(`https://${base.hostname}`)) {
            queue.push({ url: link, depth: depth + 1 });
          }
        }
      }
    } catch (e) {
      errors.push({ url, error: e.message });
      visited.set(key, { url, depth, error: e.message });
    }
    await new Promise(r => setTimeout(r, 400));
  }

  const pages = [...visited.values()].filter(p => p && !p.error);
  return {
    pagesVisited: pages.length, pages,
    emails: [...allEmails],
    files: [...new Map(allFiles.map(f => [f.url, f])).values()],
    internalLinks: [...new Set(pages.flatMap(p => p.internalLinks || []))],
    externalLinks: [...new Set(pages.flatMap(p => p.externalLinks || []))],
    techs: [...new Set(pages.flatMap(p => p.techs || []))],
    errors,
  };
}

// ─── Common File Prober ───────────────────────────────────────────────────────
export const PROBE_PATHS = [
  { path:"/robots.txt",               risk:"low",      desc:"Directivas de rastreadores" },
  { path:"/sitemap.xml",              risk:"low",      desc:"Mapa del sitio XML" },
  { path:"/.well-known/security.txt", risk:"low",      desc:"Política de seguridad" },
  { path:"/.env",                     risk:"critical", desc:"Variables de entorno — credenciales" },
  { path:"/.env.local",               risk:"critical", desc:"Variables de entorno local" },
  { path:"/.env.production",          risk:"critical", desc:"Variables de entorno producción" },
  { path:"/.git/config",              risk:"critical", desc:"Config repositorio Git" },
  { path:"/.git/HEAD",                risk:"critical", desc:"Referencia HEAD de Git" },
  { path:"/.gitignore",               risk:"medium",   desc:"Lista exclusiones Git" },
  { path:"/wp-config.php",            risk:"critical", desc:"Config WordPress (DB creds)" },
  { path:"/wp-login.php",             risk:"high",     desc:"Login WordPress" },
  { path:"/wp-admin/",                risk:"high",     desc:"Panel admin WordPress" },
  { path:"/administrator/",           risk:"high",     desc:"Panel admin Joomla" },
  { path:"/phpmyadmin/",              risk:"high",     desc:"Panel phpMyAdmin" },
  { path:"/admin/",                   risk:"high",     desc:"Panel de administración" },
  { path:"/admin/login",              risk:"high",     desc:"Login de admin" },
  { path:"/backup/",                  risk:"high",     desc:"Directorio de backups" },
  { path:"/backup.zip",               risk:"critical", desc:"Archivo de backup" },
  { path:"/backup.sql",               risk:"critical", desc:"Dump de base de datos" },
  { path:"/db.sql",                   risk:"critical", desc:"Dump SQL" },
  { path:"/database.sql",             risk:"critical", desc:"Dump de base de datos" },
  { path:"/.htaccess",                risk:"medium",   desc:"Config Apache" },
  { path:"/web.config",               risk:"medium",   desc:"Config IIS" },
  { path:"/config.php",               risk:"high",     desc:"Config PHP" },
  { path:"/config.yml",               risk:"high",     desc:"Config YAML" },
  { path:"/config.json",              risk:"high",     desc:"Config JSON" },
  { path:"/server-status",            risk:"medium",   desc:"Estado servidor Apache" },
  { path:"/nginx_status",             risk:"medium",   desc:"Estado Nginx" },
  { path:"/api/",                     risk:"medium",   desc:"Endpoint de API" },
  { path:"/api/v1/",                  risk:"medium",   desc:"API v1" },
  { path:"/api/v2/",                  risk:"medium",   desc:"API v2" },
  { path:"/graphql",                  risk:"medium",   desc:"Endpoint GraphQL" },
  { path:"/swagger.json",             risk:"high",     desc:"Documentación API Swagger" },
  { path:"/swagger-ui.html",          risk:"high",     desc:"UI Swagger" },
  { path:"/openapi.json",             risk:"high",     desc:"Spec OpenAPI" },
  { path:"/.DS_Store",                risk:"medium",   desc:"Metadata macOS" },
  { path:"/package.json",             risk:"medium",   desc:"Deps Node.js expuestas" },
  { path:"/composer.json",            risk:"medium",   desc:"Deps PHP expuestas" },
  { path:"/Dockerfile",               risk:"medium",   desc:"Config Docker" },
  { path:"/docker-compose.yml",       risk:"high",     desc:"Config Docker Compose" },
  { path:"/.travis.yml",              risk:"medium",   desc:"Config CI Travis" },
  { path:"/humans.txt",               risk:"low",      desc:"Créditos del sitio" },
  { path:"/elmah.axd",                risk:"high",     desc:"Log errores ASP.NET" },
  { path:"/login",                    risk:"low",      desc:"Página de login" },
  { path:"/dashboard",                risk:"low",      desc:"Dashboard" },
  { path:"/uploads/",                 risk:"medium",   desc:"Directorio uploads" },
  { path:"/files/",                   risk:"medium",   desc:"Directorio de archivos" },
  { path:"/storage/",                 risk:"medium",   desc:"Storage Laravel" },
  { path:"/crossdomain.xml",          risk:"low",      desc:"Política cross-domain" },
];

export async function probeFiles(domain, onProgress) {
  const results = [];
  for (let i = 0; i < PROBE_PATHS.length; i++) {
    const { path, risk, desc } = PROBE_PATHS[i];
    onProgress?.(i + 1, PROBE_PATHS.length, path);
    try {
      const { httpCode, contents } = await proxyGet(`https://${domain}${path}`, 8000);
      results.push({ path, risk, desc, httpCode, size: contents?.length || 0, accessible: httpCode > 0 && httpCode < 400 });
    } catch {
      results.push({ path, risk, desc, httpCode: 0, size: 0, accessible: false });
    }
  }
  return results;
}

// ─── Custom Path Prober ───────────────────────────────────────────────────────
export async function probeCustomPaths(domain, paths, onProgress) {
  const results = [];
  for (let i = 0; i < paths.length; i++) {
    const raw = paths[i].trim(); if (!raw) continue;
    const path = raw.startsWith("/") ? raw : `/${raw}`;
    onProgress?.(i + 1, paths.length, path);
    try {
      const { httpCode, contents } = await proxyGet(`https://${domain}${path}`, 8000);
      results.push({ path, httpCode, size: contents?.length || 0, accessible: httpCode > 0 && httpCode < 400, contents: contents?.slice(0, 500) || "" });
    } catch {
      results.push({ path, httpCode: 0, size: 0, accessible: false, contents: "" });
    }
  }
  return results;
}

// ─── Content Search ───────────────────────────────────────────────────────────
export function searchInPages(pages, pattern) {
  const re = pattern instanceof RegExp ? pattern : new RegExp(pattern.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "gi");
  return pages.filter(p => p && !p.error).flatMap(p => {
    const html = p._html || "";
    const matches = [];
    let m; re.lastIndex = 0;
    while ((m = re.exec(html)) !== null && matches.length < 8) {
      const ctx = html.slice(Math.max(0, m.index - 60), m.index + m[0].length + 60)
        .replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
      matches.push(ctx);
    }
    return matches.length ? [{ url: p.url, matches }] : [];
  });
}

// ─── Export ───────────────────────────────────────────────────────────────────
export function exportReconResults(domain, results) {
  const data = {
    target: domain, timestamp: new Date().toISOString(),
    subdomains: results.subdomains,
    files: (results.files || []).filter(f => f.accessible),
    fileLinks: results.fileLinks || [],
    customPaths: (results.customPaths || []).filter(f => f.accessible),
    internalLinks: results.internalLinks, externalLinks: results.externalLinks,
    emails: results.emails, techs: results.techs, robots: results.robots,
    deepCrawl: results.deepCrawl ? {
      pagesVisited: results.deepCrawl.pagesVisited,
      pages: results.deepCrawl.pages.map(p => ({ url: p.url, title: p.title, emails: p.emails, il: p.internalLinks?.length, el: p.externalLinks?.length })),
    } : null,
  };
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
  const a = Object.assign(document.createElement("a"), { href: URL.createObjectURL(blob), download: `recon-${domain}-${Date.now()}.json` });
  a.click(); URL.revokeObjectURL(a.href);
}
