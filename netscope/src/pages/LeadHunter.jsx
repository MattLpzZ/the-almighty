import { useState } from "react";
import { useWorkspace } from "../context/WorkspaceContext.jsx";

const SEV_COLOR = { CRITICAL:"#ef4444", HIGH:"#f97316", MEDIUM:"#f59e0b", LOW:"#3b82f6" };
const SEV_BG    = { CRITICAL:"rgba(239,68,68,.1)", HIGH:"rgba(249,115,22,.1)", MEDIUM:"rgba(245,158,11,.1)", LOW:"rgba(59,130,246,.1)" };

const AV_COLOR  = { NETWORK:"#ef4444", ADJACENT:"#f97316", LOCAL:"#f59e0b", PHYSICAL:"#22c55e" };
const AC_COLOR  = { LOW:"#ef4444", HIGH:"#22c55e" };
const PR_COLOR  = { NONE:"#ef4444", LOW:"#f97316", HIGH:"#22c55e" };

// ── NVD direct fetch ──────────────────────────────────────────────────────────
async function fetchNVD(days = 7, minScore = 7.0) {
  const now   = new Date();
  const start = new Date(now - days * 86400000);
  const fmt   = d => d.toISOString().slice(0, 19) + ".000";
  const url   = `https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate=${fmt(start)}&pubEndDate=${fmt(now)}&cvssV3Severity=${minScore >= 9 ? "CRITICAL" : minScore >= 7 ? "HIGH" : "MEDIUM"}&resultsPerPage=40`;

  const r = await fetch(url, { headers: { Accept: "application/json" } });
  if (!r.ok) throw new Error(`NVD ${r.status}`);
  const d = await r.json();

  return (d.vulnerabilities || []).map(({ cve }) => {
    const m31 = cve.metrics?.cvssMetricV31?.[0];
    const m30 = cve.metrics?.cvssMetricV30?.[0];
    const m   = m31 || m30;
    const score = m?.cvssData?.baseScore ?? 0;
    if (score < minScore) return null;

    const cvss = m?.cvssData;
    const desc = cve.descriptions?.find(x => x.lang === "en")?.value || "";
    const sev  = score >= 9 ? "CRITICAL" : score >= 7 ? "HIGH" : score >= 4 ? "MEDIUM" : "LOW";

    const techs = (cve.configurations || []).flatMap(cfg =>
      (cfg.nodes || []).flatMap(n =>
        (n.cpeMatch || []).map(c => {
          const parts = c.criteria?.split(":") || [];
          return parts[4] ? `${parts[3]}:${parts[4]}` : null;
        }).filter(Boolean)
      )
    ).slice(0, 10);

    const refs = (cve.references || []).map(r => r.url).slice(0, 5);

    return {
      id:                  cve.id,
      description:         desc,
      score,
      severity:            sev,
      published:           cve.published?.slice(0, 10),
      modified:            cve.lastModified?.slice(0, 10),
      known_exploited:     false,
      attack_vector:       cvss?.attackVector,
      attack_complexity:   cvss?.attackComplexity,
      privileges_required: cvss?.privilegesRequired,
      user_interaction:    cvss?.userInteraction,
      scope:               cvss?.scope,
      conf_impact:         cvss?.confidentialityImpact,
      integ_impact:        cvss?.integrityImpact,
      avail_impact:        cvss?.availabilityImpact,
      vector_string:       cvss?.vectorString,
      exploitability_score: m?.exploitabilityScore ?? 0,
      impact_score:        m?.impactScore ?? 0,
      cwe:                 (cve.weaknesses || []).map(w => w.description?.[0]?.value).filter(Boolean).slice(0, 2),
      technologies:        techs,
      refs,
    };
  }).filter(Boolean);
}

// ── MetaTag chip ──────────────────────────────────────────────────────────────
function MetaTag({ label, value, colors }) {
  const c = (colors && colors[value]) || "#444";
  if (!value) return null;
  return (
    <div style={{ display:"flex", flexDirection:"column", alignItems:"center", gap:2 }}>
      <span style={{ fontFamily:"var(--font-mono)", fontSize:7, color:"#333", letterSpacing:.5 }}>{label}</span>
      <span style={{
        fontFamily:"var(--font-mono)", fontSize:7.5, fontWeight:700,
        color:c, background:`${c}12`, border:`1px solid ${c}28`,
        borderRadius:3, padding:"1px 6px", letterSpacing:.3, whiteSpace:"nowrap",
      }}>{value}</span>
    </div>
  );
}

// ── CVE Card ─────────────────────────────────────────────────────────────────
function CveCard({ cve, onAddExp }) {
  const [expanded, setExpanded] = useState(false);
  const color = SEV_COLOR[cve.severity] || "#444";

  return (
    <div style={{
      background:"#0a0a0a", border:"1px solid #1a1a1a",
      borderLeft:`2px solid ${color}`,
      borderRadius:7, overflow:"hidden", marginBottom:6,
    }}>
      {/* Header */}
      <div
        onClick={() => setExpanded(v => !v)}
        style={{ padding:"10px 14px", cursor:"pointer", userSelect:"none" }}>
        <div style={{ display:"flex", alignItems:"flex-start", gap:12 }}>
          {/* Score */}
          <div style={{ minWidth:38, textAlign:"center", flexShrink:0 }}>
            <div style={{ fontFamily:"var(--font-mono)", fontSize:18, fontWeight:700, color, lineHeight:1 }}>{cve.score}</div>
            <div style={{ fontFamily:"var(--font-mono)", fontSize:7, color:`${color}99`, letterSpacing:.5 }}>{cve.severity}</div>
          </div>

          <div style={{ flex:1, minWidth:0 }}>
            <div style={{ display:"flex", alignItems:"center", gap:6, flexWrap:"wrap", marginBottom:5 }}>
              <span style={{ fontFamily:"var(--font-mono)", fontSize:11, fontWeight:700, color:"#fff" }}>{cve.id}</span>
              {cve.known_exploited && (
                <span style={{ fontFamily:"var(--font-mono)", fontSize:7.5, fontWeight:700, color:"#ef4444", background:"rgba(239,68,68,.1)", border:"1px solid rgba(239,68,68,.3)", borderRadius:3, padding:"0 5px", letterSpacing:.5 }}>⚠ CISA KEV</span>
              )}
              {cve.cwe?.[0] && (
                <span style={{ fontFamily:"var(--font-mono)", fontSize:7.5, color:"#8b5cf6", background:"rgba(139,92,246,.1)", border:"1px solid rgba(139,92,246,.2)", borderRadius:3, padding:"0 5px" }}>{cve.cwe[0]}</span>
              )}
              {cve.attack_vector && (
                <span style={{ fontFamily:"var(--font-mono)", fontSize:7.5, color:AV_COLOR[cve.attack_vector]||"#444", background:`${AV_COLOR[cve.attack_vector]||"#444"}12`, border:`1px solid ${AV_COLOR[cve.attack_vector]||"#444"}28`, borderRadius:3, padding:"0 5px" }}>{cve.attack_vector}</span>
              )}
              <span style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#333", marginLeft:"auto" }}>{cve.published}</span>
            </div>
            <div style={{ fontSize:10, color:"#444", lineHeight:1.6 }}>
              {expanded ? cve.description : (cve.description?.slice(0, 180) || "") + ((cve.description?.length || 0) > 180 ? "…" : "")}
            </div>
          </div>

          <span style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#333", flexShrink:0, paddingTop:2 }}>
            {expanded ? "▲" : "▼"}
          </span>
        </div>

        {/* Tech chips */}
        {!expanded && cve.technologies?.length > 0 && (
          <div style={{ display:"flex", gap:4, flexWrap:"wrap", marginTop:8, paddingLeft:50 }}>
            {cve.technologies.slice(0, 5).map((t, i) => (
              <span key={i} style={{ fontFamily:"var(--font-mono)", fontSize:7.5, background:"rgba(59,130,246,.08)", border:"1px solid rgba(59,130,246,.2)", color:"rgba(59,130,246,.6)", borderRadius:3, padding:"0 5px" }}>{t}</span>
            ))}
            {cve.technologies.length > 5 && <span style={{ fontSize:8, color:"#333" }}>+{cve.technologies.length - 5}</span>}
          </div>
        )}
      </div>

      {/* Expanded detail */}
      {expanded && (
        <div style={{ borderTop:"1px solid #111", padding:"12px 14px", display:"flex", flexDirection:"column", gap:10 }}>

          {/* CVSS breakdown */}
          {cve.attack_vector && (
            <div>
              <div style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#444", letterSpacing:1, marginBottom:7 }}>
                CVSS BREAKDOWN {cve.vector_string ? `— ${cve.vector_string}` : ""}
              </div>
              <div style={{ display:"flex", gap:10, flexWrap:"wrap" }}>
                <MetaTag label="Attack Vector"    value={cve.attack_vector}       colors={AV_COLOR} />
                <MetaTag label="Complexity"       value={cve.attack_complexity}   colors={AC_COLOR} />
                <MetaTag label="Privileges Req."  value={cve.privileges_required} colors={PR_COLOR} />
                <MetaTag label="User Interaction" value={cve.user_interaction}    />
                <MetaTag label="Scope"            value={cve.scope}               />
                <MetaTag label="Confidentiality"  value={cve.conf_impact}         />
                <MetaTag label="Integrity"        value={cve.integ_impact}        />
                <MetaTag label="Availability"     value={cve.avail_impact}        />
              </div>
            </div>
          )}

          {/* Sub-scores */}
          {(cve.exploitability_score > 0 || cve.impact_score > 0) && (
            <div style={{ display:"flex", gap:16 }}>
              {cve.exploitability_score > 0 && (
                <div>
                  <div style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#444", letterSpacing:1, marginBottom:3 }}>EXPLOITABILITY</div>
                  <div style={{ fontFamily:"var(--font-mono)", fontSize:14, fontWeight:700, color: cve.exploitability_score >= 3 ? "#f97316" : "#22c55e" }}>{cve.exploitability_score.toFixed(1)}</div>
                </div>
              )}
              {cve.impact_score > 0 && (
                <div>
                  <div style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#444", letterSpacing:1, marginBottom:3 }}>IMPACT</div>
                  <div style={{ fontFamily:"var(--font-mono)", fontSize:14, fontWeight:700, color: cve.impact_score >= 5 ? "#ef4444" : "#f97316" }}>{cve.impact_score.toFixed(1)}</div>
                </div>
              )}
            </div>
          )}

          {/* Affected products */}
          {cve.technologies?.length > 0 && (
            <div>
              <div style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#444", letterSpacing:1, marginBottom:6 }}>
                AFFECTED PRODUCTS ({cve.technologies.length})
              </div>
              <div style={{ display:"flex", gap:4, flexWrap:"wrap" }}>
                {cve.technologies.map((t, i) => (
                  <span key={i} style={{
                    fontFamily:"var(--font-mono)", fontSize:8, padding:"2px 7px",
                    background:"rgba(59,130,246,.08)", border:"1px solid rgba(59,130,246,.2)",
                    color:"#3b82f6", borderRadius:3,
                  }}>{t}</span>
                ))}
              </div>
            </div>
          )}

          {/* References */}
          {cve.refs?.length > 0 && (
            <div>
              <div style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#444", letterSpacing:1, marginBottom:5 }}>
                REFERENCES
              </div>
              {cve.refs.map((r, i) => (
                <a key={i} href={r} target="_blank" rel="noreferrer" style={{
                  display:"block", fontFamily:"var(--font-mono)", fontSize:8.5, color:"#3b82f6",
                  textDecoration:"none", lineHeight:2, wordBreak:"break-all",
                  opacity:.7,
                }}
                  onMouseEnter={e => e.currentTarget.style.opacity="1"}
                  onMouseLeave={e => e.currentTarget.style.opacity=".7"}>
                  {r}
                </a>
              ))}
            </div>
          )}

          {/* Actions */}
          <div style={{ display:"flex", gap:6, flexWrap:"wrap" }}>
            <a
              href={`https://nvd.nist.gov/vuln/detail/${cve.id}`}
              target="_blank" rel="noreferrer"
              style={{
                height:28, padding:"0 12px",
                display:"inline-flex", alignItems:"center",
                fontFamily:"var(--font-mono)", fontSize:8, letterSpacing:.5,
                background:"transparent", border:"1px solid #282828",
                borderRadius:5, color:"#888", textDecoration:"none",
              }}>NVD ↗</a>
            <button
              onClick={() => onAddExp(cve)}
              style={{
                height:28, padding:"0 12px", borderRadius:5,
                background:"rgba(34,197,94,.08)", border:"1px solid rgba(34,197,94,.25)",
                color:"#22c55e", fontFamily:"var(--font-mono)", fontSize:8,
                letterSpacing:.5, cursor:"pointer",
              }}>+ FINDINGS</button>
          </div>
        </div>
      )}
    </div>
  );
}

// ── Main ──────────────────────────────────────────────────────────────────────
export default function LeadHunter() {
  const { addCve, addFinding, setBoardOpen } = useWorkspace();

  const [cves,       setCves]       = useState([]);
  const [loading,    setLoading]    = useState(false);
  const [error,      setError]      = useState("");
  const [days,       setDays]       = useState(7);
  const [minScore,   setMinScore]   = useState(7);

  async function loadCves() {
    setLoading(true);
    setCves([]);
    setError("");
    try {
      const data = await fetchNVD(days, minScore);
      setCves(data.sort((a, b) => b.score - a.score));
    } catch (e) {
      setError(e.message || "NVD request failed");
    }
    setLoading(false);
  }

  function addToFindings(cve) {
    addCve({ cveId:cve.id, cvss:cve.score, severity:cve.severity, desc:cve.description?.slice(0,120), tech:cve.technologies?.[0]||"", targetId:"global" });
    if (cve.known_exploited) {
      addFinding({ severity:"CRITICAL", type:"known-exploited", detail:`${cve.id} is in CISA KEV — actively exploited`, url:`https://nvd.nist.gov/vuln/detail/${cve.id}` });
    }
    setBoardOpen(true);
  }

  const INPUT = {
    height:30, padding:"0 10px",
    background:"#0a0a0a", border:"1px solid #282828",
    borderRadius:5, color:"#fff",
    fontFamily:"var(--font-mono)", fontSize:10, outline:"none",
  };

  return (
    <div style={{ display:"flex", flexDirection:"column", flex:1, overflow:"hidden", background:"#000" }}>

      {/* Controls */}
      <div style={{
        display:"flex", alignItems:"flex-end", gap:12,
        padding:"12px 20px", borderBottom:"1px solid #1a1a1a",
        flexShrink:0, flexWrap:"wrap",
      }}>
        <div>
          <div style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#444", letterSpacing:1, marginBottom:5 }}>DAYS BACK</div>
          <select value={days} onChange={e => setDays(+e.target.value)} style={{ ...INPUT, width:120 }}>
            <option value={3}>3 days</option>
            <option value={7}>7 days</option>
            <option value={14}>14 days</option>
            <option value={30}>30 days</option>
          </select>
        </div>
        <div>
          <div style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#444", letterSpacing:1, marginBottom:5 }}>MIN CVSS</div>
          <select value={minScore} onChange={e => setMinScore(+e.target.value)} style={{ ...INPUT, width:120 }}>
            <option value={7}>7.0+ (High)</option>
            <option value={8}>8.0+</option>
            <option value={9}>9.0+ (Critical)</option>
          </select>
        </div>
        <button
          onClick={loadCves}
          disabled={loading}
          style={{
            height:30, padding:"0 20px", borderRadius:5,
            background: loading ? "transparent" : "#fff",
            border:`1px solid ${loading ? "#282828" : "#fff"}`,
            color: loading ? "#444" : "#000",
            fontFamily:"var(--font-mono)", fontSize:10, fontWeight:700,
            letterSpacing:1, cursor: loading ? "not-allowed" : "pointer",
            transition:"all .1s",
          }}>
          {loading ? "LOADING NVD…" : "LOAD CVEs →"}
        </button>

        {cves.length > 0 && (
          <div style={{ marginLeft:"auto", display:"flex", gap:16 }}>
            {[
              { l:"TOTAL", v:cves.length, c:"#fff" },
              { l:"CRITICAL", v:cves.filter(c=>c.severity==="CRITICAL").length, c:"#ef4444" },
              { l:"HIGH", v:cves.filter(c=>c.severity==="HIGH").length, c:"#f97316" },
            ].map(s => (
              <div key={s.l} style={{ display:"flex", alignItems:"baseline", gap:5 }}>
                <span style={{ fontFamily:"var(--font-mono)", fontSize:14, fontWeight:700, color:s.c }}>{s.v}</span>
                <span style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#444", letterSpacing:1 }}>{s.l}</span>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Content */}
      <div style={{ flex:1, overflowY:"auto", padding:"16px 20px" }}>

        {/* Error */}
        {error && (
          <div style={{
            fontFamily:"var(--font-mono)", fontSize:9,
            color:"#ef4444", background:"rgba(239,68,68,.06)",
            border:"1px solid rgba(239,68,68,.2)",
            borderRadius:6, padding:"10px 14px", marginBottom:14,
          }}>
            NVD error: {error}
          </div>
        )}

        {/* Empty */}
        {!loading && cves.length === 0 && !error && (
          <div style={{ display:"flex", flexDirection:"column", alignItems:"center", justifyContent:"center", gap:10, padding:"80px 0" }}>
            <div style={{ width:40, height:40, borderRadius:10, background:"#0a0a0a", border:"1px solid #1a1a1a", display:"flex", alignItems:"center", justifyContent:"center", fontSize:18 }}>◬</div>
            <div style={{ fontFamily:"var(--font-mono)", fontSize:11, color:"#333", letterSpacing:2 }}>CVE HUNTER</div>
            <div style={{ fontSize:11, color:"#1a1a1a", textAlign:"center", maxWidth:280, lineHeight:1.7 }}>
              Press LOAD CVEs to fetch recent vulnerabilities directly from NVD/NIST
            </div>
          </div>
        )}

        {/* Loading */}
        {loading && (
          <div style={{ display:"flex", flexDirection:"column", alignItems:"center", gap:8, padding:"60px 0" }}>
            <div style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#444", letterSpacing:2 }}>QUERYING NVD…</div>
            <div style={{ fontSize:9, color:"#333" }}>nvd.nist.gov · rate limited to 1 req/6s</div>
          </div>
        )}

        {/* CVE list */}
        {cves.map(cve => (
          <CveCard key={cve.id} cve={cve} onAddExp={addToFindings} />
        ))}
      </div>
    </div>
  );
}
