import { useState, useRef } from "react";
import { useWorkspace } from "../context/WorkspaceContext.jsx";

const API = import.meta.env.VITE_API_URL?.replace(/\/$/, "") || null;

// ── Tech detection from headers/body ─────────────────────────────────────────
const TECH_SIGS = [
  { name:"WordPress",   test: h => h["x-powered-by"]?.includes("WordPress") || h["link"]?.includes("wp-json") },
  { name:"Drupal",      test: h => h["x-generator"]?.includes("Drupal") },
  { name:"Joomla",      test: h => h["x-content-encoded-by"]?.includes("Joomla") },
  { name:"Laravel",     test: h => h["x-powered-by"]?.includes("Laravel") },
  { name:"Django",      test: h => h["x-frame-options"] && h["csrfmiddlewaretoken"] },
  { name:"Next.js",     test: h => h["x-powered-by"]?.includes("Next.js") },
  { name:"Nginx",       test: h => h["server"]?.toLowerCase().includes("nginx") },
  { name:"Apache",      test: h => h["server"]?.toLowerCase().includes("apache") },
  { name:"IIS",         test: h => h["server"]?.toLowerCase().includes("iis") || h["x-aspnet-version"] },
  { name:"Cloudflare",  test: h => h["cf-ray"] || h["cf-cache-status"] },
  { name:"PHP",         test: h => h["x-powered-by"]?.includes("PHP") },
  { name:"ASP.NET",     test: h => h["x-powered-by"]?.includes("ASP.NET") || h["x-aspnet-version"] },
  { name:"Node.js",     test: h => h["x-powered-by"]?.includes("Express") || h["x-powered-by"]?.includes("Node") },
];

const TECH_COLOR = {
  WordPress:"#21759b", Drupal:"#0678be", Joomla:"#f44321",
  Laravel:"#ff2d20", Django:"#092e20", "Next.js":"#000",
  Nginx:"#009639", Apache:"#d22128", IIS:"#0078d4",
  Cloudflare:"#f48120", PHP:"#8892bf", "ASP.NET":"#512bd4", "Node.js":"#339933",
};

const SEC_HEADERS = [
  { h:"strict-transport-security", label:"HSTS",    good:true  },
  { h:"content-security-policy",   label:"CSP",     good:true  },
  { h:"x-frame-options",           label:"X-Frame", good:true  },
  { h:"x-content-type-options",    label:"X-CTO",   good:true  },
  { h:"referrer-policy",           label:"Referrer",good:true  },
  { h:"permissions-policy",        label:"Perms",   good:true  },
  { h:"server",                    label:"Server",  good:false },
  { h:"x-powered-by",              label:"X-PBy",   good:false },
];

// ── Fetch headers via CORS proxy or backend ───────────────────────────────────
async function fetchHeaders(domain) {
  const url = `https://${domain}`;
  if (API) {
    try {
      const r = await fetch(`${API}/headers?url=${encodeURIComponent(url)}`, { signal: AbortSignal.timeout(12000) });
      if (r.ok) {
        const d = await r.json();
        return d.headers || {};
      }
    } catch {}
  }
  // Fallback: use allorigins proxy to get headers
  try {
    const proxy = `https://api.allorigins.win/get?url=${encodeURIComponent(url)}`;
    const r = await fetch(proxy, { signal: AbortSignal.timeout(14000) });
    if (!r.ok) return {};
    const { headers: h } = await r.json().catch(() => ({ headers:{} }));
    return h || {};
  } catch {
    return {};
  }
}

// ── DNS via Cloudflare DoH ────────────────────────────────────────────────────
async function dnsAll(domain) {
  const types = ["A", "AAAA", "MX", "TXT", "NS", "CNAME"];
  const results = await Promise.all(types.map(async t => {
    try {
      const r = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=${t}`, {
        headers: { Accept:"application/dns-json" },
        signal: AbortSignal.timeout(8000),
      });
      if (!r.ok) return { type:t, records:[] };
      const d = await r.json();
      return { type:t, records:(d.Answer||[]).map(rec => ({ data:rec.data, ttl:rec.TTL })) };
    } catch {
      return { type:t, records:[] };
    }
  }));
  return results.filter(r => r.records.length > 0);
}

// ── NVD CVE lookup for a tech ─────────────────────────────────────────────────
async function nvdByKeyword(keyword) {
  try {
    const r = await fetch(`https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=${encodeURIComponent(keyword)}&cvssV3Severity=HIGH&resultsPerPage=5`, {
      signal: AbortSignal.timeout(12000),
    });
    if (!r.ok) return [];
    const d = await r.json();
    return (d.vulnerabilities || []).map(({ cve }) => {
      const m = cve.metrics?.cvssMetricV31?.[0] || cve.metrics?.cvssMetricV30?.[0];
      const score = m?.cvssData?.baseScore ?? 0;
      const sev   = score >= 9 ? "CRITICAL" : score >= 7 ? "HIGH" : "MEDIUM";
      return {
        id:    cve.id,
        score,
        sev,
        tech:  keyword,
        desc:  cve.descriptions?.find(x => x.lang==="en")?.value?.slice(0,120)||"",
      };
    }).filter(c => c.score >= 7).slice(0, 3);
  } catch { return []; }
}

// ── Subdomain count via crt.sh ────────────────────────────────────────────────
async function crtshCount(domain) {
  try {
    const r = await fetch(`https://crt.sh/?q=%.${domain}&output=json`, { signal: AbortSignal.timeout(10000) });
    if (!r.ok) return 0;
    const d = await r.json();
    return new Set(d.map(e => e.name_value?.split("\n")).flat().filter(n => n?.endsWith(domain))).size;
  } catch { return 0; }
}

export default function TargetProfiler() {
  const { addTarget, addCve, addFinding } = useWorkspace();

  const [domain,   setDomain]   = useState("");
  const [running,  setRunning]  = useState(false);
  const [phase,    setPhase]    = useState("");
  const [done,     setDone]     = useState(false);

  const [dns,      setDns]      = useState([]);
  const [headers,  setHeaders]  = useState({});
  const [techs,    setTechs]    = useState([]);
  const [cves,     setCves]     = useState([]);
  const [subCount, setSubCount] = useState(null);
  const [score,    setScore]    = useState(null);

  const abortRef = useRef(null);

  function reset() {
    setDone(false); setPhase(""); setDns([]); setHeaders({});
    setTechs([]); setCves([]); setSubCount(null); setScore(null);
  }

  async function run() {
    const d = domain.trim().replace(/^https?:\/\//, "").split("/")[0];
    if (!d || running) return;
    reset();
    setRunning(true);
    abortRef.current?.abort();
    abortRef.current = new AbortController();

    try {
      // Phase 1: DNS
      setPhase("DNS");
      const dnsData = await dnsAll(d);
      setDns(dnsData);

      // Phase 2: HTTP headers + tech
      setPhase("HTTP");
      const hdrs = await fetchHeaders(d);
      setHeaders(hdrs);

      const detected = TECH_SIGS.filter(sig => sig.test(hdrs)).map(sig => sig.name);
      setTechs(detected);

      // Phase 3: Subdomains
      setPhase("SUBDOMAINS");
      const subs = await crtshCount(d);
      setSubCount(subs);

      // Phase 4: CVEs for detected techs (max 2 techs to avoid rate limit)
      if (detected.length > 0) {
        setPhase("CVEs");
        const cveResults = await Promise.all(
          detected.slice(0, 2).map(t => nvdByKeyword(t))
        );
        const flat = cveResults.flat().sort((a,b) => b.score - a.score);
        setCves(flat);

        // Push to workspace
        addTarget({ value:d, type:"domain", addedFrom:"domain-profiler" });
        flat.forEach(c => addCve({ cveId:c.id, cvss:c.score, severity:c.sev, targetId:d }));
        if (flat.some(c => c.score >= 9)) {
          addFinding({ targetId:d, type:"Domain Scan", label:`${flat.length} CVEs · ${detected.join(", ")}`, severity:"CRITICAL", detail:flat.map(c=>c.id).join(", "), source:"Domain Intel" });
        }
      }

      // Security score
      const hasGoodHeaders = SEC_HEADERS.filter(s => s.good && hdrs[s.h]).length;
      const exposesBad     = SEC_HEADERS.filter(s => !s.good && hdrs[s.h]).length;
      const cveHigh        = cves.filter(c => c.score >= 9).length;
      let sc = 100 - exposesBad * 10 - cveHigh * 15;
      sc += hasGoodHeaders * 5;
      setScore(Math.max(0, Math.min(100, Math.round(sc))));

    } catch (e) {
      if (e.name !== "AbortError") console.error(e);
    }

    setRunning(false);
    setPhase("");
    setDone(true);
  }

  const ipRecord = dns.find(d => d.type === "A")?.records?.[0]?.data;
  const scoreColor = score === null ? "#444" : score >= 70 ? "#22c55e" : score >= 40 ? "#f59e0b" : "#ef4444";

  const PHASES_LIST = ["DNS","HTTP","SUBDOMAINS","CVEs"];

  return (
    <div style={{ display:"flex", flexDirection:"column", flex:1, overflow:"hidden", background:"#000" }}>

      {/* Input bar */}
      <div style={{
        display:"flex", alignItems:"center", gap:10,
        padding:"10px 20px", borderBottom:"1px solid #1a1a1a", flexShrink:0,
      }}>
        <span style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#444", letterSpacing:1.5, whiteSpace:"nowrap" }}>TARGET</span>
        <input
          value={domain}
          onChange={e => setDomain(e.target.value)}
          onKeyDown={e => e.key === "Enter" && run()}
          placeholder="domain.com or https://site.com"
          disabled={running}
          style={{
            flex:1, maxWidth:400, height:30, padding:"0 10px",
            background:"#0a0a0a", border:"1px solid #282828", borderRadius:5,
            color:"#fff", fontFamily:"var(--font-mono)", fontSize:11, outline:"none",
          }}
        />
        {!running ? (
          <button onClick={run} disabled={!domain.trim()} style={{
            height:30, padding:"0 20px", borderRadius:5,
            background: domain.trim() ? "#fff" : "#111",
            border:`1px solid ${domain.trim() ? "#fff" : "#282828"}`,
            color: domain.trim() ? "#000" : "#444",
            fontFamily:"var(--font-mono)", fontSize:10, fontWeight:700,
            letterSpacing:1, cursor: domain.trim() ? "pointer" : "not-allowed",
          }}>PROFILE →</button>
        ) : (
          <button onClick={() => { abortRef.current?.abort(); setRunning(false); }} style={{
            height:30, padding:"0 20px", borderRadius:5,
            background:"transparent", border:"1px solid #ef4444",
            color:"#ef4444", fontFamily:"var(--font-mono)", fontSize:10,
            fontWeight:700, letterSpacing:1, cursor:"pointer",
          }}>STOP ■</button>
        )}

        {/* Phase progress */}
        {running && (
          <div style={{ display:"flex", alignItems:"center", gap:8 }}>
            {PHASES_LIST.map(p => (
              <div key={p} style={{ display:"flex", alignItems:"center", gap:4 }}>
                <span style={{
                  width:5, height:5, borderRadius:"50%",
                  background: phase === p ? "#f59e0b" : done || PHASES_LIST.indexOf(p) < PHASES_LIST.indexOf(phase) ? "#22c55e" : "#282828",
                  flexShrink:0,
                }} />
                <span style={{ fontFamily:"var(--font-mono)", fontSize:8, color: phase === p ? "#f59e0b" : "#444" }}>{p}</span>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Results */}
      <div style={{ flex:1, overflowY:"auto", padding:"20px", display:"flex", flexDirection:"column", gap:16 }}>

        {/* Empty state */}
        {!running && !done && (
          <div style={{ flex:1, display:"flex", flexDirection:"column", alignItems:"center", justifyContent:"center", gap:10, padding:"80px 0" }}>
            <div style={{ width:40, height:40, borderRadius:10, background:"#0a0a0a", border:"1px solid #1a1a1a", display:"flex", alignItems:"center", justifyContent:"center", fontSize:18 }}>⊙</div>
            <div style={{ fontFamily:"var(--font-mono)", fontSize:11, color:"#333", letterSpacing:2 }}>DOMAIN INTEL</div>
            <div style={{ fontSize:11, color:"#1a1a1a", textAlign:"center", maxWidth:280, lineHeight:1.7 }}>
              Enter a domain to profile: DNS records, tech stack, exposed headers, CVEs
            </div>
          </div>
        )}

        {/* Summary card */}
        {(done || running) && (domain || ipRecord) && (
          <div style={{
            background:"#0a0a0a", border:"1px solid #1a1a1a",
            borderRadius:8, padding:"16px 20px",
            display:"flex", gap:20, alignItems:"center",
          }}>
            <div style={{ textAlign:"center", flexShrink:0 }}>
              <div style={{ fontFamily:"var(--font-mono)", fontSize:32, fontWeight:700, color:scoreColor, lineHeight:1 }}>
                {score ?? "—"}
              </div>
              <div style={{ fontFamily:"var(--font-mono)", fontSize:7, color:scoreColor, letterSpacing:2, marginTop:2 }}>SCORE</div>
            </div>
            <div style={{ flex:1 }}>
              <div style={{ fontSize:14, fontWeight:600, color:"#fff", marginBottom:6 }}>
                {domain.trim().replace(/^https?:\/\//, "").split("/")[0]}
                {ipRecord && <span style={{ fontFamily:"var(--font-mono)", fontSize:11, color:"#444", marginLeft:10 }}>{ipRecord}</span>}
              </div>
              <div style={{ display:"flex", gap:6, flexWrap:"wrap" }}>
                {techs.length > 0 && (
                  <span style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#3b82f6", background:"rgba(59,130,246,.1)", border:"1px solid rgba(59,130,246,.2)", borderRadius:3, padding:"1px 7px" }}>
                    {techs.length} tech{techs.length>1?"s":""}
                  </span>
                )}
                {subCount !== null && subCount > 0 && (
                  <span style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#f59e0b", background:"rgba(245,158,11,.1)", border:"1px solid rgba(245,158,11,.2)", borderRadius:3, padding:"1px 7px" }}>
                    {subCount} subdomains
                  </span>
                )}
                {cves.length > 0 && (
                  <span style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#ef4444", background:"rgba(239,68,68,.1)", border:"1px solid rgba(239,68,68,.2)", borderRadius:3, padding:"1px 7px" }}>
                    {cves.length} CVEs
                  </span>
                )}
              </div>
            </div>
          </div>
        )}

        {/* DNS Records */}
        {dns.length > 0 && (
          <div>
            <div style={{ display:"flex", alignItems:"center", gap:8, marginBottom:10 }}>
              <span style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#444", letterSpacing:1 }}>DNS RECORDS</span>
              <div style={{ flex:1, height:1, background:"#1a1a1a" }} />
            </div>
            <div style={{ display:"flex", flexDirection:"column", gap:4 }}>
              {dns.map((group, gi) => group.records.map((rec, ri) => (
                <div key={`${gi}-${ri}`} style={{
                  display:"flex", alignItems:"center", gap:10,
                  padding:"8px 12px", background:"#0a0a0a",
                  border:"1px solid #1a1a1a", borderRadius:5,
                }}>
                  <span style={{ fontFamily:"var(--font-mono)", fontSize:9, fontWeight:700, color:"#888", width:50, flexShrink:0 }}>{group.type}</span>
                  <span style={{ fontFamily:"var(--font-mono)", fontSize:10, color:"#fff", flex:1, wordBreak:"break-all" }}>{rec.data}</span>
                  <span style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#333", flexShrink:0 }}>TTL {rec.ttl}</span>
                </div>
              )))}
            </div>
          </div>
        )}

        {/* Tech Stack */}
        {techs.length > 0 && (
          <div>
            <div style={{ display:"flex", alignItems:"center", gap:8, marginBottom:10 }}>
              <span style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#444", letterSpacing:1 }}>TECH STACK</span>
              <div style={{ flex:1, height:1, background:"#1a1a1a" }} />
            </div>
            <div style={{ display:"flex", flexWrap:"wrap", gap:6 }}>
              {techs.map(t => (
                <div key={t} style={{
                  display:"flex", alignItems:"center", gap:6,
                  padding:"5px 10px", borderRadius:5,
                  background:`${TECH_COLOR[t]||"#444"}12`,
                  border:`1px solid ${TECH_COLOR[t]||"#444"}30`,
                }}>
                  <span style={{ width:5, height:5, borderRadius:"50%", background:TECH_COLOR[t]||"#888", flexShrink:0 }} />
                  <span style={{ fontSize:11, color:"#fff", fontWeight:500 }}>{t}</span>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Security Headers */}
        {Object.keys(headers).length > 0 && (
          <div>
            <div style={{ display:"flex", alignItems:"center", gap:8, marginBottom:10 }}>
              <span style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#444", letterSpacing:1 }}>SECURITY HEADERS</span>
              <div style={{ flex:1, height:1, background:"#1a1a1a" }} />
            </div>
            <div style={{ display:"grid", gridTemplateColumns:"repeat(4,1fr)", gap:4 }}>
              {SEC_HEADERS.map(s => {
                const present = !!headers[s.h];
                const ok = s.good ? present : !present;
                return (
                  <div key={s.h} style={{
                    padding:"8px 10px", borderRadius:5,
                    background:"#0a0a0a", border:"1px solid #1a1a1a",
                    display:"flex", alignItems:"center", gap:6,
                  }}>
                    <span style={{ width:5, height:5, borderRadius:"50%", background: ok ? "#22c55e" : "#ef4444", flexShrink:0 }} />
                    <span style={{ fontFamily:"var(--font-mono)", fontSize:9, color: ok ? "#888" : "#444" }}>{s.label}</span>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {/* CVEs */}
        {cves.length > 0 && (
          <div>
            <div style={{ display:"flex", alignItems:"center", gap:8, marginBottom:10 }}>
              <span style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#444", letterSpacing:1 }}>CVEs — DETECTED STACK</span>
              <div style={{ flex:1, height:1, background:"#1a1a1a" }} />
            </div>
            <div style={{ display:"flex", flexDirection:"column", gap:5 }}>
              {cves.map(c => {
                const col = c.score >= 9 ? "#ef4444" : c.score >= 7 ? "#f97316" : "#f59e0b";
                return (
                  <div key={c.id} style={{
                    padding:"10px 14px", background:"#0a0a0a",
                    border:"1px solid #1a1a1a", borderLeft:`2px solid ${col}`,
                    borderRadius:6,
                  }}>
                    <div style={{ display:"flex", alignItems:"center", gap:8, marginBottom:5 }}>
                      <span style={{ fontFamily:"var(--font-mono)", fontSize:11, fontWeight:700, color:"#fff" }}>{c.id}</span>
                      <span style={{ fontFamily:"var(--font-mono)", fontSize:8, fontWeight:700, padding:"1px 6px", borderRadius:3, background:`${col}14`, color:col, border:`1px solid ${col}30` }}>{c.score} {c.sev}</span>
                      <span style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#3b82f6", background:"rgba(59,130,246,.1)", border:"1px solid rgba(59,130,246,.2)", borderRadius:3, padding:"1px 6px" }}>{c.tech}</span>
                    </div>
                    <div style={{ fontSize:10, color:"#444", lineHeight:1.6 }}>{c.desc}</div>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {done && cves.length === 0 && techs.length > 0 && (
          <div style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#22c55e", padding:"4px 0" }}>
            No high CVEs found for detected stack
          </div>
        )}
      </div>
    </div>
  );
}
