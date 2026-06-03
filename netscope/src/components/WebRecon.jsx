import { useState, useRef, useCallback, useEffect } from "react";
import {
  discoverSubdomains, crawlPage, fetchRobots, fetchSitemap,
  probeFiles, probeCustomPaths, deepCrawl, searchInPages,
  exportReconResults, PROBE_PATHS, FILE_PATTERNS,
} from "../utils/scraper.js";
import { exportReconXLSX } from "../utils/excel.js";
import ProxyPanel from "./ProxyPanel.jsx";
import BoardButton from "./BoardButton.jsx";

const RISK_COLOR = { critical: "#ff2d55", high: "#ff6b35", medium: "#ffd60a", low: "#32d74b" };
const FILE_TYPE_COLOR = { documents: "#0a84ff", archives: "#ff6b35", databases: "#ff2d55", code: "#bf5af2", config: "#ffd60a", media: "#32d74b", data: "#64d2ff" };

// ─── Dork Categories ──────────────────────────────────────────────────────────
const DORK_CATEGORIES = {
  admin: {
    label: "Admin Panels", icon: "🔑", color: "#ff6b35",
    dorks: (s) => [
      { label: "Login pages",         q: `${s}intitle:"login" inurl:admin` },
      { label: "Admin index",         q: `${s}inurl:admin/index.php` },
      { label: "phpMyAdmin",          q: `${s}inurl:phpmyadmin intext:"welcome to"` },
      { label: "cPanel / WHM",        q: `${s}inurl:2083 OR inurl:2087 intitle:"cPanel"` },
      { label: "Admin dashboard",     q: `${s}intitle:"dashboard" inurl:admin` },
      { label: "Webmin",              q: `${s}inurl:10000 intitle:"Webmin"` },
      { label: "Control panel",       q: `${s}intitle:"control panel" inurl:login` },
    ],
  },
  config: {
    label: "Config / Secrets", icon: "⚙", color: "#ffd60a",
    dorks: (s) => [
      { label: ".env files",           q: `${s}filetype:env intext:"DB_PASSWORD"` },
      { label: "wp-config exposed",    q: `${s}inurl:wp-config.php.bak OR inurl:wp-config.txt` },
      { label: "config.php",           q: `${s}filetype:php inurl:config intext:"password"` },
      { label: ".htpasswd",            q: `${s}filetype:htpasswd intext:":"` },
      { label: "API keys",             q: `${s}intext:"api_key" OR intext:"api_secret" filetype:env` },
      { label: "AWS credentials",      q: `${s}filetype:cfg intext:"aws_access_key_id"` },
      { label: "Private keys (.pem)",  q: `${s}filetype:pem intext:"PRIVATE KEY"` },
    ],
  },
  creds: {
    label: "Credenciales", icon: "🔓", color: "#ff2d55",
    dorks: (s) => [
      { label: "Passwords in text",    q: `${s}intext:"password" filetype:log` },
      { label: "Login dump",           q: `${s}intext:"username" intext:"password" filetype:csv` },
      { label: "SSH credentials",      q: `${s}intext:"id_rsa" filetype:txt` },
      { label: "FTP credentials",      q: `${s}intext:"ftp://" intext:"password" filetype:txt` },
      { label: "DB connection string",  q: `${s}intext:"jdbc:mysql://" filetype:properties` },
      { label: "Token in URL",         q: `${s}inurl:"token=" OR inurl:"access_token="` },
      { label: "Pastebin creds",       q: `site:pastebin.com "password" "${s ? s.replace("site:", "").replace(" ", "") : "email"}"` },
    ],
  },
  database: {
    label: "Bases de datos", icon: "🗄", color: "#0a84ff",
    dorks: (s) => [
      { label: "SQL dump",             q: `${s}filetype:sql intext:"INSERT INTO"` },
      { label: "MySQL errors",         q: `${s}intext:"Warning: mysql_fetch_array()"` },
      { label: "phpMyAdmin open",      q: `${s}intitle:"phpMyAdmin" intext:"Welcome to phpMyAdmin"` },
      { label: "MongoDB exposed",      q: `${s}inurl:27017 intitle:"MongoDB"` },
      { label: "Elasticsearch",        q: `${s}inurl:9200 intitle:"elasticsearch"` },
      { label: "Redis exposed",        q: `${s}inurl:6379 intitle:"redis"` },
      { label: ".sqlite files",        q: `${s}filetype:sqlite OR filetype:db intext:"users"` },
    ],
  },
  vulns: {
    label: "Vulnerabilidades", icon: "🩸", color: "#bf5af2",
    dorks: (s) => [
      { label: "LFI candidates",       q: `${s}inurl:"?page=" OR inurl:"?file=" OR inurl:"?include="` },
      { label: "SQLi candidates",      q: `${s}inurl:"?id=" intext:"error"` },
      { label: "Open redirect",        q: `${s}inurl:"?redirect=" OR inurl:"?url=" OR inurl:"?next="` },
      { label: "RFI candidates",       q: `${s}inurl:"?root=" OR inurl:"?path="` },
      { label: "PHP warnings",         q: `${s}intext:"Fatal error" intext:"on line" inurl:.php` },
      { label: "Stack traces",         q: `${s}intext:"at java.lang" OR intext:"Traceback (most recent"` },
      { label: "IDOR pattern",         q: `${s}inurl:"?user_id=" OR inurl:"?account=" OR inurl:"?order="` },
    ],
  },
  files: {
    label: "Archivos Expuestos", icon: "📂", color: "#32d74b",
    dorks: (s) => [
      { label: "Directory listing",    q: `${s}intitle:"index of /"` },
      { label: "Backup files",         q: `${s}filetype:bak OR filetype:backup OR filetype:old` },
      { label: "Log files",            q: `${s}filetype:log intext:"error" OR intext:"warning"` },
      { label: "Excel / CSV data",     q: `${s}filetype:xlsx OR filetype:csv intext:"password"` },
      { label: "PDF documents",        q: `${s}filetype:pdf intext:"confidential" OR intext:"internal"` },
      { label: "Source code zips",     q: `${s}filetype:zip OR filetype:tar.gz intext:"source"` },
      { label: "Git repos exposed",    q: `${s}inurl:"/.git/config"` },
    ],
  },
  cameras: {
    label: "Cámaras / IoT", icon: "📷", color: "#64d2ff",
    dorks: (s) => [
      { label: "IP Cameras",           q: `${s}intitle:"IP Camera" inurl:view/index.shtml` },
      { label: "Webcam live",          q: `${s}inurl:"/view.shtml" intitle:"Live View"` },
      { label: "Hikvision DVR",        q: `${s}intitle:"Hikvision" inurl:/doc/page/login.asp` },
      { label: "Dahua NVR",            q: `${s}intitle:"Dahua" inurl:/RPC2_Login` },
      { label: "Router admin",         q: `${s}intitle:"router" inurl:login.asp` },
      { label: "Printer web UI",       q: `${s}intitle:"HP LaserJet" OR intitle:"EPSON" inurl:admin` },
      { label: "SCADA / HMI",          q: `${s}intitle:"SCADA" OR intitle:"HMI" inurl:login` },
    ],
  },
  cms: {
    label: "CMS / WordPress", icon: "🌐", color: "#ff6b35",
    dorks: (s) => [
      { label: "WP login pages",       q: `${s}inurl:wp-login.php` },
      { label: "WP user enum",         q: `${s}inurl:"?author=1" intitle:"WordPress"` },
      { label: "WP xmlrpc",            q: `${s}inurl:xmlrpc.php intitle:"XML-RPC"` },
      { label: "Joomla admin",         q: `${s}inurl:administrator/index.php intitle:"Joomla"` },
      { label: "Drupal admin",         q: `${s}inurl:user/login intitle:"Drupal"` },
      { label: "Magento admin",        q: `${s}inurl:index.php/admin intitle:"Magento"` },
      { label: "Laravel debug",        q: `${s}intext:"Laravel" intext:"APP_DEBUG=true"` },
    ],
  },
  api: {
    label: "APIs Expuestas", icon: "⚡", color: "#0a84ff",
    dorks: (s) => [
      { label: "Swagger UI",           q: `${s}inurl:swagger-ui.html OR inurl:/api/swagger` },
      { label: "GraphQL endpoint",     q: `${s}inurl:/graphql OR inurl:graphiql` },
      { label: "API docs exposed",     q: `${s}intitle:"API Reference" inurl:docs OR inurl:api` },
      { label: "REST APIs with keys",  q: `${s}inurl:/api/v1 intext:"api_key"` },
      { label: "Postman collections",  q: `site:api.getpostman.com "${s ? s.replace("site:", "").replace(" ", "") : "api"}"` },
      { label: "Firebase open",        q: `${s}site:firebaseio.com/.json` },
      { label: "Exposed endpoints",    q: `${s}inurl:"/api/" filetype:json` },
    ],
  },
  leaks: {
    label: "Leaks / Dumps", icon: "💧", color: "#ff2d55",
    dorks: (s) => [
      { label: "GitHub secrets",       q: `site:github.com "${s ? s.replace("site:", "").replace(" ", "") : "password"}" "secret" OR "token" OR "api_key"` },
      { label: "Pastebin dumps",       q: `site:pastebin.com "${s ? s.replace("site:", "").replace(" ", "") : "dump"}" "password"` },
      { label: "SQL dumps online",     q: `${s}filetype:sql "INSERT INTO \`users\`"` },
      { label: "Leaked emails",        q: `${s}filetype:txt intext:"@gmail.com" intext:"password"` },
      { label: "BREACH mentions",      q: `${s}intitle:"breach" OR intitle:"leaked" filetype:txt` },
      { label: "Trello boards",        q: `site:trello.com/b "${s ? s.replace("site:", "").replace(" ", "") : "password"}"` },
      { label: "Google Sheets",        q: `site:docs.google.com/spreadsheets "${s ? s.replace("site:", "").replace(" ", "") : "password"}"` },
    ],
  },
};

// ─── Sub-components ───────────────────────────────────────────────────────

function LogLine({ msg, type }) {
  const color = {
    success: "#32d74b", error: "#ff2d55", warn: "#ffd60a", cmd: "#bf5af2",
  }[type] || "#0a84ff";
  return <div style={{ color, fontSize: 10, lineHeight: 1.7, fontFamily: "monospace", wordBreak: "break-all" }}>{msg}</div>;
}

function Badge({ text, color }) {
  return (
    <span style={{ fontSize: 7, padding: "1px 5px", borderRadius: 3, background: `${color}18`, color, fontWeight: 700, letterSpacing: 1, textTransform: "uppercase", border: `1px solid ${color}30`, flexShrink: 0 }}>
      {text}
    </span>
  );
}

function Section({ title, count, color = "#32d74b", defaultOpen = true, children }) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <div style={{ marginBottom: 8, border: "1px solid #12182a", borderRadius: 8, overflow: "hidden" }}>
      <button onClick={() => setOpen(o => !o)}
        style={{ width: "100%", display: "flex", justifyContent: "space-between", alignItems: "center", padding: "8px 12px", background: "#0a0e18", border: "none", cursor: "pointer", fontFamily: "monospace" }}>
        <span style={{ fontSize: 9, color, letterSpacing: 2, fontWeight: 700 }}>{title}</span>
        <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
          <span style={{ fontSize: 12, fontWeight: 800, color, fontFamily: "'Orbitron'" }}>{count}</span>
          <span style={{ fontSize: 10, color: "#4a5568" }}>{open ? "▲" : "▼"}</span>
        </div>
      </button>
      {open && <div style={{ background: "#060810", maxHeight: 360, overflowY: "auto" }}>{children}</div>}
    </div>
  );
}

function ProgressBar({ done, total, current }) {
  if (!total) return null;
  const pct = Math.round((done / total) * 100);
  return (
    <div style={{ marginTop: 8 }}>
      <div style={{ display: "flex", justifyContent: "space-between", fontSize: 8, color: "#4a5568", marginBottom: 3 }}>
        <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", maxWidth: "78%", fontFamily: "monospace" }}>{current}</span>
        <span>{done}/{total} ({pct}%)</span>
      </div>
      <div style={{ height: 3, background: "#12182a", borderRadius: 2, overflow: "hidden" }}>
        <div style={{ width: `${pct}%`, height: "100%", background: "linear-gradient(90deg,#32d74b,#0a84ff)", transition: "width .15s" }} />
      </div>
    </div>
  );
}

// ─── Scan mode definitions ────────────────────────────────────────────────

const SCAN_MODES = [
  { id: "subdomains", label: "Subdominios",   icon: "🌐", desc: "crt.sh — certificate transparency" },
  { id: "crawl",      label: "Crawl básico",  icon: "🔍", desc: "Links, emails, tech (1 página)" },
  { id: "deep",       label: "Deep Crawl",    icon: "🕷",  desc: "Sigue links internos recursivamente" },
  { id: "robots",     label: "Robots/Sitemap",icon: "🗺",  desc: "robots.txt + sitemap.xml" },
  { id: "files",      label: "File Hunter",   icon: "📂", desc: `${PROBE_PATHS.length} rutas conocidas` },
  { id: "custom",     label: "Rutas Custom",  icon: "✏️",  desc: "Prueba tus propias rutas" },
];

// ─── Main Component ───────────────────────────────────────────────────────

export default function WebRecon() {
  const [target, setTarget]         = useState("");
  const [modes, setModes]           = useState({ subdomains: true, crawl: true, robots: true, files: true, deep: false, custom: false });
  const [deepOptions, setDeepOpts]  = useState({ maxPages: 15, maxDepth: 2 });
  const [customPaths, setCustomPaths] = useState("");
  const [searchPattern, setSearch]  = useState("");
  const [running, setRunning]       = useState(false);
  const [logs, setLogs]             = useState([{ msg: "[*] Web Recon listo — ingresa un dominio y selecciona módulos.", type: "info" }]);
  const [progress, setProgress]     = useState({ done: 0, total: 0, current: "" });
  const [results, setResults]       = useState(null);
  const [searchResults, setSearchResults] = useState(null);
  const [dorkQuery, setDorkQuery]       = useState("");
  const [dorkDomain, setDorkDomain]     = useState("");
  const [generatedDorks, setGeneratedDorks] = useState([]);
  const [dorkResults, setDorkResults]   = useState(null);
  const [dorkRunning, setDorkRunning]   = useState(false);
  const abortRef  = useRef(false);
  const logRef    = useRef(null);
  const startRef  = useRef(null);
  const [agentMode, setAgentMode] = useState(false);
  const [agentStep, setAgentStep] = useState("");

  const openInEngine = (engine, query) => {
    const q = encodeURIComponent(query);
    const urls = {
      google: `https://www.google.com/search?q=${q}`,
      bing:   `https://www.bing.com/search?q=${q}`,
      ddg:    `https://duckduckgo.com/?q=${q}`,
    };
    window.open(urls[engine], "_blank");
  };

  const generateDorks = (categoryKey = null) => {
    const site = dorkDomain.trim() ? `site:${dorkDomain.trim()} ` : "";
    if (categoryKey && DORK_CATEGORIES[categoryKey]) {
      setGeneratedDorks(DORK_CATEGORIES[categoryKey].dorks(site));
      return;
    }
    const raw = dorkQuery.trim();
    if (!raw) return;
    const dorks = [];
    const extMatch = raw.match(/^\.?([a-zA-Z0-9]{1,8})$/);
    if (extMatch) {
      const ext = extMatch[1];
      dorks.push({ label: `filetype:${ext}`,       q: `${site}filetype:${ext}` });
      dorks.push({ label: `Index of .${ext}`,       q: `${site}intitle:"index of" ".${ext}"` });
      dorks.push({ label: `.${ext} + credenciales`, q: `${site}filetype:${ext} password OR secret OR credentials OR token` });
      dorks.push({ label: `GitHub .${ext}`,         q: `site:github.com "${ext}" filetype:${ext}` });
      dorks.push({ label: `Pastebin .${ext}`,       q: `site:pastebin.com ".${ext}"` });
      dorks.push({ label: `Google Drive .${ext}`,   q: `site:drive.google.com ".${ext}"` });
      dorks.push({ label: `S3 .${ext}`,             q: `site:s3.amazonaws.com ".${ext}"` });
    }
    dorks.push({ label: `"${raw}"`,                 q: `${site}"${raw}"` });
    dorks.push({ label: `inurl:"${raw}"`,           q: `${site}inurl:"${raw}"` });
    dorks.push({ label: `intext:"${raw}"`,          q: `${site}intext:"${raw}"` });
    dorks.push({ label: `"index of" + "${raw}"`,    q: `${site}intitle:"index of" "${raw}"` });
    dorks.push({ label: `GitHub`,                   q: `site:github.com "${raw}"` });
    dorks.push({ label: `Pastebin`,                 q: `site:pastebin.com "${raw}"` });
    dorks.push({ label: `Trello / Notion`,          q: `(site:trello.com OR site:notion.so) "${raw}"` });
    dorks.push({ label: `S3 / GCS`,                q: `(site:s3.amazonaws.com OR site:storage.googleapis.com) "${raw}"` });
    if (dorkDomain.trim()) {
      dorks.push({ label: `Related`,               q: `related:${dorkDomain.trim()}` });
      dorks.push({ label: `Cache`,                 q: `cache:${dorkDomain.trim()}` });
    }
    setGeneratedDorks(dorks);
  };

  const runDorkHunt = useCallback(async () => {
    const rawDomain = dorkDomain.trim() || (target.trim() ? parseDomain(target) : "");
    const rawQuery  = dorkQuery.trim();
    if (!rawDomain || dorkRunning) return;
    const domain = rawDomain;
    const extMatch = rawQuery.match(/^\.?([a-zA-Z0-9]{1,8})$/);
    const ext = extMatch ? extMatch[1] : null;

    setDorkRunning(true);
    setDorkResults(null);
    log(`[*] CDX scan — ${ext ? `*.${ext}` : `"${rawQuery || "*"}"`} en ${domain}`, "cmd");

    const found = [];

    // Wayback Machine CDX API — CORS open
    try {
      const filter = ext
        ? `&filter=original:.*\\.${ext}$`
        : rawQuery ? `&filter=original:.*${encodeURIComponent(rawQuery).replace(/%/g, "%25")}.*` : "";
      const url = `https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(domain)}&matchType=domain&output=json&fl=original,statuscode,timestamp${filter}&collapse=urlkey&limit=300`;
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 20000);
      const res = await fetch(url, { signal: ctrl.signal });
      clearTimeout(timer);
      if (res.ok) {
        const data = await res.json();
        if (data.length > 1) {
          const fields = data[0];
          data.slice(1).forEach(row => {
            const obj = {};
            fields.forEach((f, i) => { obj[f] = row[i]; });
            if (!found.find(r => r.url === obj.original))
              found.push({ url: obj.original, status: obj.statuscode, ts: obj.timestamp, source: "Wayback" });
          });
          log(`[+] Wayback Machine: ${data.length - 1} URL(s) indexadas`, "success");
        } else {
          log(`[-] Wayback: sin resultados`, "warn");
        }
      }
    } catch (e) {
      if (e.name !== "AbortError") log(`[!] Wayback error: ${e.message}`, "error");
    }

    // Common Crawl — via CORS proxy
    try {
      const infoRes = await fetch("https://index.commoncrawl.org/collinfo.json");
      if (infoRes.ok) {
        const indexes = await infoRes.json();
        const idx = indexes[0]?.id;
        if (idx) {
          const cdxUrl = `https://index.commoncrawl.org/${idx}-index?url=*.${domain}&matchType=domain&output=json&fl=url,status&limit=200`;
          const proxyUrl = `https://api.allorigins.win/get?url=${encodeURIComponent(cdxUrl)}`;
          const ctrl = new AbortController();
          const timer = setTimeout(() => ctrl.abort(), 25000);
          const res = await fetch(proxyUrl, { signal: ctrl.signal });
          clearTimeout(timer);
          if (res.ok) {
            const wrapped = await res.json();
            const lines = (wrapped.contents || "").trim().split("\n").filter(Boolean);
            let added = 0;
            lines.forEach(line => {
              try {
                const obj = JSON.parse(line);
                const match = ext ? obj.url?.includes(`.${ext}`) : (!rawQuery || obj.url?.includes(rawQuery));
                if (obj.url && match && !found.find(r => r.url === obj.url)) {
                  found.push({ url: obj.url, status: obj.status || "?", source: "CommonCrawl" });
                  added++;
                }
              } catch {}
            });
            if (added > 0) log(`[+] CommonCrawl (${idx}): ${added} URL(s)`, "success");
            else log(`[-] CommonCrawl: sin resultados`, "warn");
          }
        }
      }
    } catch (e) {
      if (e.name !== "AbortError") log(`[!] CommonCrawl: ${e.message}`, "error");
    }

    setDorkResults({ domain, query: rawQuery, items: found, ts: Date.now() });
    setDorkRunning(false);
    log(`[*] CDX completo — ${found.length} URL(s) encontradas`, found.length > 0 ? "success" : "warn");
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [target, dorkQuery, dorkDomain, dorkRunning]);

  const log = useCallback((msg, type = "info") => {
    setLogs(prev => [...prev.slice(-300), { msg, type }]);
    setTimeout(() => { if (logRef.current) logRef.current.scrollTop = logRef.current.scrollHeight; }, 30);
  }, []);

  const toggleMode = id => setModes(m => ({ ...m, [id]: !m[id] }));
  const parseDomain = raw => raw.trim().replace(/^https?:\/\//, "").split("/")[0].split("?")[0];

  const start = useCallback(async () => {
    if (!target.trim() || running) return;
    const domain = parseDomain(target);
    abortRef.current = false;
    setRunning(true);
    setProgress({ done: 0, total: 0, current: "" });
    setSearchResults(null);

    const res = {
      domain, subdomains: [], internalLinks: [], externalLinks: [],
      emails: [], techs: [], files: [], fileLinks: [], customPaths: [],
      robots: null, deepCrawl: null,
    };
    setResults(null);

    log(`$ netscope recon --target ${domain} --modules [${Object.entries(modes).filter(([,v])=>v).map(([k])=>k).join(",")}]`, "cmd");
    log(`[*] Iniciando reconocimiento sobre ${domain}...`);

    // ── Robots / Sitemap ────────────────────────────────────────────
    if (modes.robots && !abortRef.current) {
      log("[*] Fetching robots.txt...");
      try {
        const rb = await fetchRobots(domain);
        res.robots = rb;
        if (rb.found) {
          log(`[+] robots.txt — ${rb.disallowed.length} Disallow, ${rb.sitemaps.length} Sitemap(s)`, "success");
          rb.disallowed.slice(0, 6).forEach(p => log(`    Disallow: ${p}`));
          if (rb.sitemaps[0]) {
            try {
              const urls = await fetchSitemap(rb.sitemaps[0]);
              res.internalLinks = [...new Set([...res.internalLinks, ...urls])];
              log(`[+] Sitemap: ${urls.length} URLs`, "success");
            } catch { log("[!] Sitemap inaccesible", "warn"); }
          }
        } else {
          log("[*] robots.txt no encontrado");
        }
      } catch (e) { log(`[!] robots.txt: ${e.message}`, "error"); }
    }

    // ── Subdomain Discovery ─────────────────────────────────────────
    if (modes.subdomains && !abortRef.current) {
      log("[*] Consultando crt.sh (certificate transparency)...");
      try {
        const subs = await discoverSubdomains(domain);
        res.subdomains = subs;
        log(`[+] ${subs.length} subdominios encontrados en logs TLS`, subs.length ? "success" : "info");
        subs.slice(0, 8).forEach(s => log(`    → ${s}`));
        if (subs.length > 8) log(`    ... y ${subs.length - 8} más`);
      } catch (e) { log(`[!] crt.sh: ${e.message}`, "error"); }
    }

    // ── Crawl básico (1 página) ─────────────────────────────────────
    if (modes.crawl && !modes.deep && !abortRef.current) {
      log(`[*] Crawleando https://${domain}/ ...`);
      try {
        const page = await crawlPage(`https://${domain}`);
        if (page.title) log(`[+] Título: ${page.title}`, "success");
        if (page.techs.length) log(`[+] Tech: ${page.techs.join(", ")}`, "success");
        res.techs = page.techs;
        res.emails = [...new Set([...res.emails, ...page.emails])];
        res.internalLinks = [...new Set([...res.internalLinks, ...page.internalLinks])];
        res.externalLinks = [...new Set([...res.externalLinks, ...page.externalLinks])];
        // Detect file links
        const allLinks = [...page.internalLinks, ...page.externalLinks];
        for (const link of allLinks) {
          for (const [type, re] of Object.entries(FILE_PATTERNS)) {
            if (re.test(link)) { res.fileLinks.push({ url: link, type }); break; }
          }
        }
        log(`[+] ${page.internalLinks.length} links int | ${page.externalLinks.length} ext | ${page.emails.length} emails`, "success");
        page.emails.slice(0, 5).forEach(e => log(`    📧 ${e}`));
      } catch (e) { log(`[!] Crawl: ${e.message}`, "error"); }
    }

    // ── Deep Crawl ──────────────────────────────────────────────────
    if (modes.deep && !abortRef.current) {
      log(`[*] Deep Crawl — max ${deepOptions.maxPages} páginas, profundidad ${deepOptions.maxDepth}...`);
      try {
        const dc = await deepCrawl(`https://${domain}`, {
          maxPages: deepOptions.maxPages,
          maxDepth: deepOptions.maxDepth,
          abortSignal: { get aborted() { return abortRef.current; } },
          onProgress: (done, total, url, depth) => {
            setProgress({ done, total, current: url });
            log(`[+] [${done}/${total}] depth:${depth} ${url}`, "success");
          },
        });
        res.deepCrawl = dc;
        res.emails = [...new Set([...res.emails, ...dc.emails])];
        res.internalLinks = [...new Set([...res.internalLinks, ...dc.internalLinks])];
        res.externalLinks = [...new Set([...res.externalLinks, ...dc.externalLinks])];
        res.techs = [...new Set([...res.techs, ...dc.techs])];
        res.fileLinks = [...res.fileLinks, ...dc.files];
        log(`[+] Deep Crawl completo: ${dc.pagesVisited} páginas | ${dc.files.length} archivos detectados`, "success");
        if (dc.emails.length) log(`[+] Emails: ${dc.emails.slice(0, 5).join(", ")}`, "success");
        if (dc.errors.length) log(`[!] ${dc.errors.length} páginas fallaron`, "warn");
      } catch (e) { log(`[!] Deep Crawl: ${e.message}`, "error"); }
      setProgress({ done: 0, total: 0, current: "" });
    }

    // ── File Hunter (rutas conocidas) ───────────────────────────────
    if (modes.files && !abortRef.current) {
      log(`[*] File Hunter — probando ${PROBE_PATHS.length} rutas...`);
      setProgress({ done: 0, total: PROBE_PATHS.length, current: "" });
      try {
        const files = await probeFiles(domain, (done, total, path) => setProgress({ done, total, current: path }));
        res.files = files;
        const found = files.filter(f => f.accessible);
        log(`[+] ${found.length} rutas accesibles`, found.length ? "success" : "info");
        found.forEach(f => log(`    [${f.httpCode}] ${f.path} (${f.risk})`, f.risk === "critical" ? "error" : f.risk === "high" ? "warn" : "success"));
      } catch (e) { log(`[!] File Hunter: ${e.message}`, "error"); }
      setProgress({ done: 0, total: 0, current: "" });
    }

    // ── Custom Paths ────────────────────────────────────────────────
    if (modes.custom && customPaths.trim() && !abortRef.current) {
      const paths = customPaths.split(/[\n,]/).map(p => p.trim()).filter(Boolean);
      log(`[*] Probando ${paths.length} rutas custom...`);
      setProgress({ done: 0, total: paths.length, current: "" });
      try {
        const cp = await probeCustomPaths(domain, paths, (done, total, path) => setProgress({ done, total, current: path }));
        res.customPaths = cp;
        const found = cp.filter(f => f.accessible);
        log(`[+] Custom paths: ${found.length}/${paths.length} accesibles`, found.length ? "success" : "info");
        found.forEach(f => log(`    [${f.httpCode}] ${f.path}`, "success"));
      } catch (e) { log(`[!] Custom paths: ${e.message}`, "error"); }
      setProgress({ done: 0, total: 0, current: "" });
    }

    // ── Dedup fileLinks ─────────────────────────────────────────────
    res.fileLinks = [...new Map(res.fileLinks.map(f => [f.url, f])).values()];

    log("[*] Reconocimiento completado.", "info");
    log(`[+] Subdom:${res.subdomains.length} | Links:${res.internalLinks.length}int/${res.externalLinks.length}ext | Emails:${res.emails.length} | Archivos:${res.fileLinks.length} | Rutas accesibles:${res.files.filter(f=>f.accessible).length}`, "success");

    setResults({ ...res });
    setRunning(false);
  }, [target, modes, deepOptions, customPaths, running, log]);
  startRef.current = start;

  useEffect(() => {
    const handler = (e) => {
      const { tool, action, target: t, goal } = e.detail;
      if (tool !== "recon") return;
      setAgentMode(true);
      if (goal) setAgentStep(goal);
      if (action === "scan" && t) {
        setTarget(t);
        setAgentStep(`Escaneando ${t}...`);
        setTimeout(() => startRef.current?.(), 150);
      }
    };
    window.addEventListener("h4ck:cmd", handler);
    return () => window.removeEventListener("h4ck:cmd", handler);
  }, []);

  const stop = () => {
    abortRef.current = true;
    setRunning(false);
    setProgress({ done: 0, total: 0, current: "" });
    log("[!] Detenido por el usuario.", "warn");
  };

  const doSearch = () => {
    if (!searchPattern.trim() || !results?.deepCrawl?.pages) return;
    try {
      const re = new RegExp(searchPattern, "gi");
      const found = searchInPages(results.deepCrawl.pages, re);
      setSearchResults(found);
      log(`[+] Búsqueda "${searchPattern}": ${found.length} páginas con coincidencias`, found.length ? "success" : "warn");
    } catch (e) {
      log(`[!] Regex inválida: ${e.message}`, "error");
    }
  };

  const doExport = () => { if (results) exportReconResults(results.domain, results); };

  const accessibleFiles = results?.files?.filter(f => f.accessible) || [];
  const criticalFiles   = accessibleFiles.filter(f => f.risk === "critical");

  return (
    <div style={{ display: "flex", gap: 12, height: "100%", minHeight: 0 }}>

      {/* ── Left: Controls + Log ──────────────────────────────────── */}
      <div style={{ width: 370, flexShrink: 0, display: "flex", flexDirection: "column", gap: 8, minHeight: 0 }}>

        {/* Target + options */}
        <div style={{ background: "#0a0e18", border: "1px solid #12182a", borderRadius: 10, padding: 12, flexShrink: 0 }}>
          <div style={{ fontSize: 8, color: "#4a5568", letterSpacing: 2, marginBottom: 5 }}>TARGET</div>
          <input
            value={target} onChange={e => setTarget(e.target.value)}
            onKeyDown={e => e.key === "Enter" && !running && start()}
            placeholder="example.com  o  https://example.com/page"
            style={{ width: "100%", background: "#060810", border: "1px solid #1a2540", borderRadius: 7, padding: "8px 10px", color: "#e5e5e7", fontSize: 11, fontFamily: "monospace", boxSizing: "border-box" }}
          />

          {/* Scan modes */}
          <div style={{ marginTop: 10, display: "grid", gridTemplateColumns: "1fr 1fr", gap: 4 }}>
            {SCAN_MODES.map(m => (
              <label key={m.id}
                style={{ display: "flex", alignItems: "flex-start", gap: 6, padding: "6px 8px", background: modes[m.id] ? "#32d74b08" : "#060810", border: `1px solid ${modes[m.id] ? "#32d74b33" : "#12182a"}`, borderRadius: 6, cursor: "pointer" }}>
                <input type="checkbox" checked={modes[m.id]} onChange={() => toggleMode(m.id)} style={{ marginTop: 2, accentColor: "#32d74b", flexShrink: 0 }} />
                <div>
                  <div style={{ fontSize: 9, color: modes[m.id] ? "#e5e5e7" : "#4a5568", fontWeight: 600 }}>{m.icon} {m.label}</div>
                  <div style={{ fontSize: 7, color: "#3a4555", marginTop: 1 }}>{m.desc}</div>
                </div>
              </label>
            ))}
          </div>

          {/* Deep crawl options */}
          {modes.deep && (
            <div style={{ marginTop: 8, display: "flex", gap: 6 }}>
              <div style={{ flex: 1 }}>
                <div style={{ fontSize: 7, color: "#4a5568", marginBottom: 3 }}>MAX PÁGINAS</div>
                <input type="number" min="5" max="100" value={deepOptions.maxPages}
                  onChange={e => setDeepOpts(o => ({ ...o, maxPages: +e.target.value }))}
                  style={{ width: "100%", background: "#060810", border: "1px solid #1a2540", borderRadius: 5, padding: "5px 8px", color: "#e5e5e7", fontSize: 11, fontFamily: "monospace" }} />
              </div>
              <div style={{ flex: 1 }}>
                <div style={{ fontSize: 7, color: "#4a5568", marginBottom: 3 }}>PROFUNDIDAD</div>
                <input type="number" min="1" max="5" value={deepOptions.maxDepth}
                  onChange={e => setDeepOpts(o => ({ ...o, maxDepth: +e.target.value }))}
                  style={{ width: "100%", background: "#060810", border: "1px solid #1a2540", borderRadius: 5, padding: "5px 8px", color: "#e5e5e7", fontSize: 11, fontFamily: "monospace" }} />
              </div>
            </div>
          )}

          {/* Custom paths input */}
          {modes.custom && (
            <div style={{ marginTop: 8 }}>
              <div style={{ fontSize: 7, color: "#4a5568", marginBottom: 3 }}>RUTAS CUSTOM (una por línea o separadas por coma)</div>
              <textarea value={customPaths} onChange={e => setCustomPaths(e.target.value)}
                placeholder={"/admin/dashboard\n/api/users\n/secret.txt\n/backup-2024.zip"}
                rows={4}
                style={{ width: "100%", background: "#060810", border: "1px solid #1a2540", borderRadius: 5, padding: "6px 8px", color: "#e5e5e7", fontSize: 10, fontFamily: "monospace", resize: "vertical", boxSizing: "border-box" }} />
            </div>
          )}

          {/* Buttons */}
          <div style={{ display: "flex", gap: 6, marginTop: 10 }}>
            <button onClick={start} disabled={running || !target.trim()}
              style={{ flex: 1, padding: "9px 0", background: running ? "#1a2540" : "linear-gradient(135deg,#32d74b,#28a745)", border: "none", borderRadius: 8, color: running ? "#4a5568" : "#04060c", fontWeight: 800, fontSize: 11, fontFamily: "monospace", cursor: running ? "wait" : "pointer", letterSpacing: 1 }}>
              {running ? "◌ ESCANEANDO..." : "⚡ INICIAR RECON"}
            </button>
            {running && (
              <button onClick={stop}
                style={{ padding: "9px 12px", background: "#ff2d5512", border: "1px solid #ff2d5533", borderRadius: 8, color: "#ff2d55", fontSize: 11, fontFamily: "monospace", cursor: "pointer", fontWeight: 700 }}>
                ■
              </button>
            )}
            {results && !running && (
              <>
                <button onClick={doExport}
                  style={{ padding: "9px 12px", background: "#0a84ff12", border: "1px solid #0a84ff33", borderRadius: 8, color: "#0a84ff", fontSize: 11, fontFamily: "monospace", cursor: "pointer", fontWeight: 700 }}>
                  ↓ JSON
                </button>
                <button onClick={() => exportReconXLSX(results)}
                  style={{ padding: "9px 12px", background: "#32d74b12", border: "1px solid #32d74b33", borderRadius: 8, color: "#32d74b", fontSize: 11, fontFamily: "monospace", cursor: "pointer", fontWeight: 700 }}>
                  ↓ XLSX
                </button>
              </>
            )}
          </div>

          {/* Progress */}
          <ProgressBar {...progress} />
        </div>

        {/* ── Dork Generator ─────────────────────────────────────── */}
        <div style={{ background: "#0a0e18", border: "1px solid #12182a", borderRadius: 10, overflow: "hidden", flexShrink: 0 }}>
          <div style={{ padding: "9px 14px", borderBottom: "1px solid #0e1424", display: "flex", alignItems: "center", gap: 8 }}>
            <span style={{ fontSize: 9, color: "#ffd60a", letterSpacing: 2, fontWeight: 700 }}>DORK GENERATOR</span>
            {generatedDorks.length > 0 && <span style={{ fontSize: 8, padding: "1px 6px", borderRadius: 3, background: "#ffd60a15", color: "#ffd60a", fontWeight: 600 }}>{generatedDorks.length} dorks</span>}
          </div>
          <div style={{ padding: 12 }}>
            <div style={{ fontSize: 7, color: "#3a4555", letterSpacing: 1, marginBottom: 4 }}>¿QUÉ BUSCAS?</div>
            <input
              value={dorkQuery}
              onChange={e => setDorkQuery(e.target.value)}
              onKeyDown={e => e.key === "Enter" && generateDorks()}
              placeholder=".svb  ·  admin panel  ·  config files  ·  OpenBullet"
              style={{ width: "100%", background: "#060810", border: "1px solid #1a2540", borderRadius: 6, padding: "7px 9px", color: "#e5e5e7", fontSize: 10, fontFamily: "monospace", boxSizing: "border-box", marginBottom: 6 }}
            />
            <div style={{ fontSize: 7, color: "#3a4555", letterSpacing: 1, marginBottom: 4 }}>DOMINIO (opcional, agrega site:)</div>
            <div style={{ display: "flex", gap: 6, marginBottom: 8 }}>
              <input
                value={dorkDomain}
                onChange={e => setDorkDomain(e.target.value)}
                placeholder="example.com"
                style={{ flex: 1, background: "#060810", border: "1px solid #1a2540", borderRadius: 6, padding: "6px 9px", color: "#e5e5e7", fontSize: 10, fontFamily: "monospace" }}
              />
              <button onClick={generateDorks} disabled={!dorkQuery.trim()}
                style={{ padding: "6px 14px", background: dorkQuery.trim() ? "#ffd60a18" : "#0a0e18", border: `1px solid ${dorkQuery.trim() ? "#ffd60a44" : "#1a2540"}`, borderRadius: 6, color: dorkQuery.trim() ? "#ffd60a" : "#3a4555", fontSize: 9, fontWeight: 700, cursor: dorkQuery.trim() ? "pointer" : "default" }}>
                ⚡ GENERAR
              </button>
            </div>

            {/* Category picker */}
            <div style={{ marginTop: 8, paddingTop: 8, borderTop: "1px solid #0e1424" }}>
              <div style={{ fontSize: 7, color: "#3a4555", letterSpacing: 1, marginBottom: 6 }}>CATEGORÍAS PREDEFINIDAS</div>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 4 }}>
                {Object.entries(DORK_CATEGORIES).map(([key, cat]) => (
                  <button key={key} onClick={() => generateDorks(key)}
                    style={{ padding: "5px 7px", background: `${cat.color}10`, border: `1px solid ${cat.color}28`, borderRadius: 5, color: cat.color, fontSize: 8, fontWeight: 700, cursor: "pointer", fontFamily: "monospace", textAlign: "left", letterSpacing: 0.5, display: "flex", alignItems: "center", gap: 4 }}>
                    <span style={{ fontSize: 10 }}>{cat.icon}</span>
                    {cat.label}
                  </button>
                ))}
              </div>
            </div>

            {/* CDX Archive scan */}
            <div style={{ marginTop: 8, paddingTop: 8, borderTop: "1px solid #0e1424" }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 4 }}>
                <span style={{ fontSize: 7, color: "#3a4555", letterSpacing: 1 }}>CDX ARCHIVE SCAN</span>
                <span style={{ fontSize: 7, color: "#3a4555" }}>Wayback + CommonCrawl</span>
              </div>
              <button onClick={runDorkHunt}
                disabled={dorkRunning || (!dorkDomain.trim() && !target.trim())}
                style={{ width: "100%", padding: "6px 0", background: dorkRunning ? "#1a2540" : "#0a84ff12", border: `1px solid ${dorkRunning ? "#1a2540" : "#0a84ff33"}`, borderRadius: 6, color: dorkRunning ? "#4a5568" : "#0a84ff", fontSize: 8, fontWeight: 700, cursor: dorkRunning ? "wait" : "pointer", fontFamily: "monospace" }}>
                {dorkRunning ? "◌ Escaneando archivos..." : "⚡ BUSCAR EN ARCHIVOS WEB"}
              </button>
            </div>
          </div>
        </div>

        <ProxyPanel />

        {/* Search on crawled pages */}
        {results?.deepCrawl && (
          <div style={{ background: "#0a0e18", border: "1px solid #12182a", borderRadius: 8, padding: 10, flexShrink: 0 }}>
            <div style={{ fontSize: 8, color: "#4a5568", letterSpacing: 2, marginBottom: 6 }}>BUSCAR EN PÁGINAS CRAWLEADAS</div>
            <div style={{ display: "flex", gap: 6 }}>
              <input value={searchPattern} onChange={e => setSearch(e.target.value)}
                onKeyDown={e => e.key === "Enter" && doSearch()}
                placeholder="keyword o regex (ej: password|token|secret)"
                style={{ flex: 1, background: "#060810", border: "1px solid #1a2540", borderRadius: 6, padding: "6px 8px", color: "#e5e5e7", fontSize: 10, fontFamily: "monospace" }} />
              <button onClick={doSearch}
                style={{ padding: "6px 12px", background: "#bf5af212", border: "1px solid #bf5af233", borderRadius: 6, color: "#bf5af2", fontSize: 10, fontFamily: "monospace", cursor: "pointer", fontWeight: 700 }}>
                🔎
              </button>
            </div>
          </div>
        )}

        {/* Log terminal */}
        <div style={{ flex: 1, background: "#04060c", border: "1px solid #12182a", borderRadius: 8, padding: 10, overflowY: "auto", minHeight: 120 }} ref={logRef}>
          <div style={{ display: "flex", gap: 4, marginBottom: 6 }}>
            <span style={{ width: 7, height: 7, borderRadius: "50%", background: "#ff5f57" }} />
            <span style={{ width: 7, height: 7, borderRadius: "50%", background: "#febc2e" }} />
            <span style={{ width: 7, height: 7, borderRadius: "50%", background: "#28c840" }} />
          </div>
          {logs.map((l, i) => <LogLine key={i} {...l} />)}
          {running && <span style={{ color: "#32d74b", animation: "blink 1s step-end infinite", fontSize: 10 }}>▌</span>}
        </div>
      </div>

      {/* ── Right: Results ─────────────────────────────────────────── */}
      <div style={{ flex: 1, overflowY: "auto", minHeight: 0, display: "flex", flexDirection: "column", gap: 8 }}>

        {/* Dork Results — always visible if dork hunt was run */}
        {(dorkResults || dorkRunning) && (
          <div style={{ background: "#0a0e18", border: "1px solid #ffd60a22", borderRadius: 10, overflow: "hidden", flexShrink: 0 }}>
            <div style={{ padding: "9px 14px", borderBottom: "1px solid #0e1424", background: "#060c0000", display: "flex", alignItems: "center", justifyContent: "space-between" }}>
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <span style={{ fontSize: 9, color: "#ffd60a", letterSpacing: 2, fontWeight: 700 }}>DORK RESULTS</span>
                {dorkResults && <span style={{ fontSize: 8, color: "#4a5568" }}>{dorkResults.domain}{dorkResults.query ? ` · "${dorkResults.query}"` : ""}</span>}
              </div>
              {dorkRunning && <span style={{ fontSize: 9, color: "#ffd60a", animation: "blink 1s step-end infinite" }}>◌ buscando...</span>}
              {dorkResults && <span style={{ fontSize: 8, padding: "2px 8px", borderRadius: 4, background: dorkResults.items.length ? "#ffd60a15" : "#1a2540", color: dorkResults.items.length ? "#ffd60a" : "#4a5568", fontWeight: 700 }}>{dorkResults.items.length} URLs</span>}
            </div>
            {dorkResults?.items.length > 0 && (
              <div style={{ maxHeight: 320, overflowY: "auto" }}>
                {dorkResults.items.map((item, i) => (
                  <div key={i} style={{ display: "flex", alignItems: "center", gap: 8, padding: "7px 14px", borderBottom: "1px solid #0a0e18" }}>
                    <span style={{ fontSize: 8, fontWeight: 700, color: item.status === "200" ? "#32d74b" : "#ffd60a", width: 28, flexShrink: 0 }}>{item.status}</span>
                    <a href={item.url} target="_blank" rel="noopener noreferrer"
                      style={{ flex: 1, fontSize: 9, color: "#ffd60a", textDecoration: "none", fontFamily: "monospace", wordBreak: "break-all", lineHeight: 1.5 }}>
                      {item.url}
                    </a>
                    <button onClick={() => navigator.clipboard.writeText(item.url)}
                      style={{ background: "transparent", border: "1px solid #1a2540", borderRadius: 4, padding: "2px 6px", color: "#4a5568", fontSize: 8, cursor: "pointer", flexShrink: 0 }}>
                      ⎘
                    </button>
                    <span style={{ fontSize: 7, padding: "1px 5px", borderRadius: 3, background: item.source === "Wayback" ? "#0a84ff18" : "#32d74b18", color: item.source === "Wayback" ? "#0a84ff" : "#32d74b", flexShrink: 0 }}>
                      {item.source === "Wayback" ? "WB" : "CC"}
                    </span>
                  </div>
                ))}
              </div>
            )}
            {dorkResults?.items.length === 0 && (
              <div style={{ padding: 16, fontSize: 9, color: "#3a4555", textAlign: "center" }}>Sin resultados indexados{dorkResults.query ? ` para "${dorkResults.query}"` : ""} en {dorkResults.domain}</div>
            )}
          </div>
        )}

        {/* Generated Dorks — right panel */}
        {generatedDorks.length > 0 && (
          <div style={{ background: "#0a0e18", border: "1px solid #ffd60a22", borderRadius: 10, overflow: "hidden", flexShrink: 0 }}>
            <div style={{ padding: "9px 14px", borderBottom: "1px solid #0e1424", display: "flex", alignItems: "center", justifyContent: "space-between" }}>
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <span style={{ fontSize: 9, color: "#ffd60a", letterSpacing: 2, fontWeight: 700 }}>DORKS GENERADOS</span>
                <span style={{ fontSize: 8, padding: "1px 6px", borderRadius: 3, background: "#ffd60a15", color: "#ffd60a", fontWeight: 600 }}>{generatedDorks.length}</span>
                {dorkQuery && <span style={{ fontSize: 8, color: "#4a5568" }}>"{dorkQuery}"{dorkDomain ? ` · site:${dorkDomain}` : ""}</span>}
              </div>
              <button onClick={() => setGeneratedDorks([])}
                style={{ background: "transparent", border: "none", color: "#4a5568", fontSize: 13, cursor: "pointer", lineHeight: 1 }}>✕</button>
            </div>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill,minmax(260px,1fr))", gap: 6, padding: 12, maxHeight: 420, overflowY: "auto" }}>
              {generatedDorks.map((d, i) => (
                <div key={i} style={{ background: "#060810", border: "1px solid #12182a", borderRadius: 8, padding: "8px 10px" }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 5 }}>
                    <span style={{ fontSize: 8, color: "#ffd60a", fontWeight: 700 }}>{d.label}</span>
                    <button onClick={() => navigator.clipboard.writeText(d.q)}
                      style={{ background: "transparent", border: "1px solid #1a2540", borderRadius: 3, padding: "1px 5px", color: "#4a5568", fontSize: 7, cursor: "pointer" }}>⎘</button>
                  </div>
                  <div style={{ fontSize: 7, color: "#4a5568", fontFamily: "monospace", marginBottom: 6, wordBreak: "break-all", lineHeight: 1.5 }}>{d.q}</div>
                  <div style={{ display: "flex", gap: 3 }}>
                    {[["Google", "google", "#4285f4"], ["Bing", "bing", "#00809d"], ["DDG", "ddg", "#de5833"]].map(([l, e, c]) => (
                      <button key={e} onClick={() => openInEngine(e, d.q)}
                        style={{ flex: 1, padding: "4px 0", background: `${c}10`, border: `1px solid ${c}28`, borderRadius: 4, color: c, fontSize: 8, fontWeight: 700, cursor: "pointer" }}>
                        {l}
                      </button>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {!results && !dorkResults && !dorkRunning && generatedDorks.length === 0 && (
          <div style={{ display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", flex: 1, color: "#2a3345", fontFamily: "monospace" }}>
            <div style={{ fontSize: 48, marginBottom: 14 }}>🕷</div>
            <div style={{ fontSize: 12, letterSpacing: 2, color: "#2a3345" }}>LISTO PARA RECONOCIMIENTO</div>
            <div style={{ fontSize: 9, color: "#1a2235", marginTop: 8, textAlign: "center", maxWidth: 300, lineHeight: 1.8 }}>
              Ingresa un dominio y selecciona los módulos.<br />
              Deep Crawl sigue links internos recursivamente y puede encontrar archivos, emails y páginas ocultas.
            </div>
          </div>
        )}
        {results && (
          <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>

            {/* Summary */}
            <div style={{ display: "grid", gridTemplateColumns: "repeat(6,1fr)", gap: 5 }}>
              {[
                { l: "SUBDOMINIOS",  v: results.subdomains.length,           c: "#0a84ff" },
                { l: "PÁGINAS",      v: results.deepCrawl?.pagesVisited || 1, c: "#32d74b" },
                { l: "LINKS INT.",   v: results.internalLinks.length,         c: "#32d74b" },
                { l: "LINKS EXT.",   v: results.externalLinks.length,         c: "#bf5af2" },
                { l: "EMAILS",       v: results.emails.length,                c: "#ffd60a" },
                { l: "ARCHIVOS",     v: results.fileLinks.length + accessibleFiles.length, c: "#ff2d55" },
              ].map(s => (
                <div key={s.l} style={{ background: "#0a0e18", border: "1px solid #12182a", borderRadius: 8, padding: "7px 8px", textAlign: "center" }}>
                  <div style={{ fontSize: 16, fontWeight: 800, color: s.c, fontFamily: "'Orbitron'" }}>{s.v}</div>
                  <div style={{ fontSize: 6, color: "#3a4555", letterSpacing: 1 }}>{s.l}</div>
                </div>
              ))}
            </div>

            {/* Alerts */}
            {criticalFiles.length > 0 && (
              <div style={{ background: "#ff2d5508", border: "1px solid #ff2d5530", borderRadius: 8, padding: "10px 14px", display: "flex", gap: 10, alignItems: "center" }}>
                <span style={{ fontSize: 20 }}>🚨</span>
                <div>
                  <div style={{ fontSize: 11, color: "#ff2d55", fontWeight: 700 }}>{criticalFiles.length} RUTA(S) CRÍTICA(S) ACCESIBLES</div>
                  <div style={{ fontSize: 9, color: "#8e8e93", marginTop: 2 }}>{criticalFiles.map(f => f.path).join("  •  ")}</div>
                </div>
              </div>
            )}

            {/* Tech Stack */}
            {results.techs.length > 0 && (
              <div style={{ background: "#0a0e18", border: "1px solid #12182a", borderRadius: 8, padding: "8px 12px" }}>
                <div style={{ fontSize: 8, color: "#4a5568", letterSpacing: 2, marginBottom: 6 }}>TECH STACK</div>
                <div style={{ display: "flex", flexWrap: "wrap", gap: 4 }}>
                  {results.techs.map(t => <Badge key={t} text={t} color="#0a84ff" />)}
                </div>
              </div>
            )}

            {/* Search results */}
            {searchResults && (
              <Section title={`RESULTADOS DE BÚSQUEDA — "${searchPattern}"`} count={searchResults.length} color="#bf5af2">
                {searchResults.length === 0 && <div style={{ padding: 12, fontSize: 9, color: "#3a4555" }}>Sin coincidencias en páginas crawleadas</div>}
                {searchResults.map((r, i) => (
                  <div key={i} style={{ padding: "8px 12px", borderBottom: "1px solid #0a0e18" }}>
                    <a href={r.url} target="_blank" rel="noopener noreferrer"
                      style={{ fontSize: 9, color: "#bf5af2", fontFamily: "monospace", textDecoration: "none", display: "block", marginBottom: 4 }}>{r.url}</a>
                    {r.matches.map((m, j) => (
                      <div key={j} style={{ fontSize: 8, color: "#8e8e93", background: "#0a0e18", borderRadius: 4, padding: "3px 6px", marginBottom: 2, fontFamily: "monospace" }}>...{m}...</div>
                    ))}
                  </div>
                ))}
              </Section>
            )}

            {/* File links found in pages */}
            {results.fileLinks.length > 0 && (
              <Section title="ARCHIVOS ENCONTRADOS EN PÁGINAS" count={results.fileLinks.length} color="#ff6b35">
                {Object.entries(FILE_TYPE_COLOR).map(([type, color]) => {
                  const group = results.fileLinks.filter(f => f.type === type);
                  if (!group.length) return null;
                  return (
                    <div key={type}>
                      <div style={{ padding: "5px 12px", background: "#0a0e18", display: "flex", alignItems: "center", gap: 6 }}>
                        <Badge text={type} color={color} />
                        <span style={{ fontSize: 8, color: "#3a4555" }}>{group.length} archivos</span>
                      </div>
                      {group.map(f => (
                        <div key={f.url} style={{ padding: "4px 12px 4px 24px", borderBottom: "1px solid #0a0e18" }}>
                          <a href={f.url} target="_blank" rel="noopener noreferrer"
                            style={{ fontSize: 9, color, textDecoration: "none", fontFamily: "monospace", wordBreak: "break-all" }}>{f.url}</a>
                        </div>
                      ))}
                    </div>
                  );
                })}
              </Section>
            )}

            {/* File Hunter (known paths) */}
            {accessibleFiles.length > 0 && (
              <Section title="FILE HUNTER — RUTAS CONOCIDAS ACCESIBLES" count={accessibleFiles.length} color="#ff2d55">
                {accessibleFiles.map(f => (
                  <div key={f.path} style={{ display: "flex", alignItems: "center", gap: 8, padding: "6px 12px", borderBottom: "1px solid #0a0e18" }}>
                    <span style={{ fontSize: 9, fontWeight: 800, color: f.httpCode < 300 ? "#32d74b" : "#ffd60a", width: 32 }}>{f.httpCode}</span>
                    <a href={`https://${results.domain}${f.path}`} target="_blank" rel="noopener noreferrer"
                      style={{ flex: 1, fontSize: 10, color: "#e5e5e7", textDecoration: "none", fontFamily: "monospace" }}>{f.path}</a>
                    <span style={{ fontSize: 8, color: "#4a5568", maxWidth: 140, textAlign: "right", flexShrink: 0 }}>{f.desc}</span>
                    <Badge text={f.risk} color={RISK_COLOR[f.risk] || "#8e8e93"} />
                  </div>
                ))}
              </Section>
            )}

            {/* Custom paths results */}
            {results.customPaths.length > 0 && (
              <Section title="RUTAS CUSTOM" count={results.customPaths.filter(f => f.accessible).length + " accesibles"} color="#64d2ff">
                {results.customPaths.map(f => (
                  <div key={f.path} style={{ display: "flex", alignItems: "center", gap: 8, padding: "6px 12px", borderBottom: "1px solid #0a0e18", opacity: f.accessible ? 1 : 0.4 }}>
                    <span style={{ fontSize: 9, fontWeight: 800, color: f.accessible ? "#32d74b" : "#3a4555", width: 32 }}>{f.httpCode || "ERR"}</span>
                    <a href={`https://${results.domain}${f.path}`} target="_blank" rel="noopener noreferrer"
                      style={{ flex: 1, fontSize: 10, color: f.accessible ? "#64d2ff" : "#3a4555", textDecoration: "none", fontFamily: "monospace" }}>{f.path}</a>
                    {f.accessible && f.size > 0 && <span style={{ fontSize: 7, color: "#4a5568" }}>{f.size}b</span>}
                    {f.accessible && f.contents && (
                      <span style={{ fontSize: 7, color: "#4a5568", maxWidth: 120, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", fontFamily: "monospace" }}>{f.contents.replace(/<[^>]+>/g," ").slice(0,60)}</span>
                    )}
                    <Badge text={f.accessible ? "200" : "404"} color={f.accessible ? "#32d74b" : "#3a4555"} />
                  </div>
                ))}
              </Section>
            )}

            {/* Deep crawl pages */}
            {results.deepCrawl?.pages?.length > 0 && (
              <Section title={`PÁGINAS CRAWLEADAS (${results.deepCrawl.pagesVisited})`} count="" color="#32d74b" defaultOpen={false}>
                {results.deepCrawl.pages.map((p, i) => (
                  <div key={i} style={{ padding: "6px 12px", borderBottom: "1px solid #0a0e18" }}>
                    <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
                      <span style={{ fontSize: 7, color: "#3a4555", width: 16 }}>d{p.depth}</span>
                      <a href={p.url} target="_blank" rel="noopener noreferrer"
                        style={{ flex: 1, fontSize: 9, color: "#32d74b", textDecoration: "none", fontFamily: "monospace", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{p.url}</a>
                      {p.emails?.length > 0 && <Badge text={`${p.emails.length} email`} color="#ffd60a" />}
                    </div>
                    {p.title && <div style={{ fontSize: 8, color: "#4a5568", marginTop: 2, marginLeft: 22 }}>{p.title}</div>}
                    {p.error && <div style={{ fontSize: 8, color: "#ff2d55", marginTop: 2, marginLeft: 22 }}>⚠ {p.error}</div>}
                  </div>
                ))}
              </Section>
            )}

            {/* Subdomains */}
            {results.subdomains.length > 0 && (
              <Section title="SUBDOMINIOS (crt.sh)" count={results.subdomains.length} color="#0a84ff" defaultOpen={false}>
                {results.subdomains.map(s => (
                  <div key={s} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: "5px 12px", borderBottom: "1px solid #0a0e18" }}>
                    <a href={`https://${s}`} target="_blank" rel="noopener noreferrer"
                      style={{ fontSize: 10, color: "#0a84ff", textDecoration: "none", fontFamily: "monospace" }}>{s}</a>
                    <div style={{ display: "flex", gap: 4, alignItems: "center" }}>
                      <Badge text="TLS" color="#0a84ff" />
                      <BoardButton item={{ value: s, type: "domain", addedFrom: "webrecon" }} type="domain" />
                    </div>
                  </div>
                ))}
              </Section>
            )}

            {/* Robots */}
            {results.robots?.found && (
              <Section title="ROBOTS.TXT" count={`${results.robots.disallowed.length} Disallow`} color="#ffd60a" defaultOpen={false}>
                <pre style={{ padding: 12, fontSize: 9, color: "#8e8e93", fontFamily: "monospace", whiteSpace: "pre-wrap", margin: 0 }}>
                  {results.robots.raw.slice(0, 1200)}{results.robots.raw.length > 1200 ? "\n..." : ""}
                </pre>
              </Section>
            )}

            {/* Emails */}
            {results.emails.length > 0 && (
              <Section title="EMAILS" count={results.emails.length} color="#ffd60a" defaultOpen={false}>
                {results.emails.map(e => (
                  <div key={e} style={{ padding: "5px 12px", borderBottom: "1px solid #0a0e18", fontSize: 10, color: "#ffd60a", fontFamily: "monospace" }}>📧 {e}</div>
                ))}
              </Section>
            )}

            {/* Internal Links */}
            {results.internalLinks.length > 0 && (
              <Section title="LINKS INTERNOS" count={results.internalLinks.length} color="#32d74b" defaultOpen={false}>
                {results.internalLinks.slice(0, 100).map(l => (
                  <div key={l} style={{ padding: "4px 12px", borderBottom: "1px solid #0a0e18" }}>
                    <a href={l} target="_blank" rel="noopener noreferrer"
                      style={{ fontSize: 9, color: "#32d74b", textDecoration: "none", fontFamily: "monospace", wordBreak: "break-all" }}>{l}</a>
                  </div>
                ))}
                {results.internalLinks.length > 100 && (
                  <div style={{ padding: "6px 12px", fontSize: 9, color: "#3a4555" }}>... +{results.internalLinks.length - 100} (exporta JSON para ver todos)</div>
                )}
              </Section>
            )}

            {/* External Links */}
            {results.externalLinks.length > 0 && (
              <Section title="LINKS EXTERNOS" count={results.externalLinks.length} color="#bf5af2" defaultOpen={false}>
                {results.externalLinks.slice(0, 60).map(l => (
                  <div key={l} style={{ padding: "4px 12px", borderBottom: "1px solid #0a0e18" }}>
                    <a href={l} target="_blank" rel="noopener noreferrer"
                      style={{ fontSize: 9, color: "#bf5af2", textDecoration: "none", fontFamily: "monospace", wordBreak: "break-all" }}>{l}</a>
                  </div>
                ))}
                {results.externalLinks.length > 60 && (
                  <div style={{ padding: "6px 12px", fontSize: 9, color: "#3a4555" }}>... +{results.externalLinks.length - 60}</div>
                )}
              </Section>
            )}

          </div>
        )}
      </div>
    </div>
  );
}
