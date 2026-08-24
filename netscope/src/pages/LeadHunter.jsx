import { useState } from "react";
import { useWorkspace } from "../context/WorkspaceContext.jsx";

const AI = "http://localhost:7860";

const AV_COLOR  = { NETWORK: "#ff2d55", ADJACENT: "#ff9f0a", LOCAL: "#ffd60a", PHYSICAL: "#32d74b" };
const AC_COLOR  = { LOW: "#ff2d55", HIGH: "#32d74b" };
const PR_COLOR  = { NONE: "#ff2d55", LOW: "#ff9f0a", HIGH: "#32d74b" };
const UI_COLOR  = { NONE: "#ff2d55", REQUIRED: "#32d74b" };
const IMP_COLOR = { HIGH: "#ff2d55", LOW: "#ffd60a", NONE: "#4a5568" };
const SC_COLOR  = { CHANGED: "#ff9f0a", UNCHANGED: "#4a5568" };

function MetaTag({ label, value, colors }) {
  const c = (colors && colors[value]) || "#4a5568";
  if (!value) return null;
  return (
    <div style={{ display: "flex", flexDirection: "column", alignItems: "center", gap: 2 }}>
      <span style={{ fontSize: 5.5, color: "#3a4555", letterSpacing: 0.8, textTransform: "uppercase" }}>{label}</span>
      <span style={{ fontSize: 6.5, fontWeight: 700, color: c, background: `${c}14`,
                     border: `1px solid ${c}33`, borderRadius: 3, padding: "1px 6px",
                     letterSpacing: 0.3, whiteSpace: "nowrap" }}>{value}</span>
    </div>
  );
}

function CveCard({ cve, onHunt, onAddExp }) {
  const [expanded, setExpanded] = useState(false);
  const sev   = cve.severity || (cve.score >= 9 ? "CRITICAL" : cve.score >= 7 ? "HIGH" : "MEDIUM");
  const sColor = cve.score >= 9 ? "#ff2d55" : cve.score >= 7 ? "#ff9f0a" : "#ffd60a";

  return (
    <div style={{
      background: "#040810",
      border: `1px solid ${cve.known_exploited ? "#ff2d5530" : "#0c1220"}`,
      borderLeft: `3px solid ${sColor}`,
      borderRadius: 6, marginBottom: 7, overflow: "hidden",
    }}>
      {/* Always-visible header */}
      <div style={{ padding: "9px 12px", cursor: "pointer", userSelect: "none" }}
           onClick={() => setExpanded(v => !v)}>
        <div style={{ display: "flex", alignItems: "flex-start", gap: 10 }}>
          {/* Score */}
          <div style={{ minWidth: 34, textAlign: "center", flexShrink: 0 }}>
            <div style={{ fontSize: 16, fontWeight: 900, color: sColor, lineHeight: 1 }}>{cve.score}</div>
            <div style={{ fontSize: 5.5, color: `${sColor}80`, letterSpacing: 0.8, fontWeight: 700 }}>{sev}</div>
          </div>

          <div style={{ flex: 1, minWidth: 0 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
              <span style={{ fontSize: 9, fontWeight: 700, color: "#c8ccd4", letterSpacing: 0.3 }}>{cve.id}</span>
              {cve.known_exploited && (
                <span style={{ fontSize: 6, fontWeight: 700, color: "#ff2d55", background: "#ff2d5514",
                               border: "1px solid #ff2d5544", borderRadius: 3, padding: "0 5px",
                               letterSpacing: 0.5 }}>⚠ CISA KEV</span>
              )}
              {cve.cwe?.[0] && (
                <span style={{ fontSize: 6, color: "#bf5af2", background: "#bf5af20c",
                               border: "1px solid #bf5af228", borderRadius: 3, padding: "0 5px" }}>
                  {cve.cwe[0]}
                </span>
              )}
              {cve.attack_vector && (
                <span style={{ fontSize: 6, color: AV_COLOR[cve.attack_vector] || "#4a5568",
                               background: `${AV_COLOR[cve.attack_vector] || "#4a5568"}10`,
                               border: `1px solid ${AV_COLOR[cve.attack_vector] || "#4a5568"}28`,
                               borderRadius: 3, padding: "0 5px" }}>
                  {cve.attack_vector}
                </span>
              )}
              <span style={{ fontSize: 6, color: "#2a3345", marginLeft: "auto" }}>{cve.published}</span>
            </div>
            <div style={{ fontSize: 7.5, color: "#6a7585", marginTop: 5, lineHeight: 1.55 }}>
              {expanded
                ? cve.description
                : (cve.description?.slice(0, 160) || "") + ((cve.description?.length || 0) > 160 ? "…" : "")}
            </div>
          </div>

          <span style={{ fontSize: 8, color: "#2a3345", flexShrink: 0, paddingTop: 2 }}>
            {expanded ? "▲" : "▼"}
          </span>
        </div>

        {/* Tech chips compact — collapsed only */}
        {!expanded && cve.technologies?.length > 0 && (
          <div style={{ display: "flex", gap: 4, flexWrap: "wrap", marginTop: 7, paddingLeft: 44 }}>
            {cve.technologies.slice(0, 5).map((t, i) => (
              <span key={i} style={{ fontSize: 6, background: "#0a84ff0a", border: "1px solid #0a84ff22",
                                     color: "#0a84ff70", borderRadius: 3, padding: "0 5px" }}>{t}</span>
            ))}
            {cve.technologies.length > 5 && (
              <span style={{ fontSize: 6, color: "#1a2540" }}>+{cve.technologies.length - 5} más</span>
            )}
          </div>
        )}
      </div>

      {/* Expanded detail */}
      {expanded && (
        <div style={{ borderTop: "1px solid #0b0f18", padding: "10px 12px 12px" }}>

          {/* CVSS vector breakdown */}
          {cve.attack_vector && (
            <div style={{ marginBottom: 12 }}>
              <div style={{ fontSize: 6, color: "#2a3345", letterSpacing: 1.5, fontWeight: 700, marginBottom: 7 }}>
                CVSS BREAKDOWN {cve.vector_string ? `— ${cve.vector_string}` : ""}
              </div>
              <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
                <MetaTag label="Attack Vector"   value={cve.attack_vector}       colors={AV_COLOR} />
                <MetaTag label="Complexity"      value={cve.attack_complexity}   colors={AC_COLOR} />
                <MetaTag label="Privileges Req." value={cve.privileges_required} colors={PR_COLOR} />
                <MetaTag label="User Interaction" value={cve.user_interaction}   colors={UI_COLOR} />
                <MetaTag label="Scope"           value={cve.scope}               colors={SC_COLOR} />
                <MetaTag label="Confidentiality" value={cve.conf_impact}         colors={IMP_COLOR} />
                <MetaTag label="Integrity"       value={cve.integ_impact}        colors={IMP_COLOR} />
                <MetaTag label="Availability"    value={cve.avail_impact}        colors={IMP_COLOR} />
              </div>
            </div>
          )}

          {/* Exploitability & Impact sub-scores */}
          {(cve.exploitability_score > 0 || cve.impact_score > 0) && (
            <div style={{ display: "flex", gap: 12, marginBottom: 12 }}>
              {cve.exploitability_score > 0 && (
                <div>
                  <div style={{ fontSize: 5.5, color: "#2a3345", letterSpacing: 1, marginBottom: 3 }}>EXPLOITABILITY</div>
                  <div style={{ fontSize: 13, fontWeight: 800,
                                color: cve.exploitability_score >= 3 ? "#ff9f0a" : "#32d74b" }}>
                    {cve.exploitability_score.toFixed(1)}
                  </div>
                </div>
              )}
              {cve.impact_score > 0 && (
                <div>
                  <div style={{ fontSize: 5.5, color: "#2a3345", letterSpacing: 1, marginBottom: 3 }}>IMPACT</div>
                  <div style={{ fontSize: 13, fontWeight: 800,
                                color: cve.impact_score >= 5 ? "#ff2d55" : "#ff9f0a" }}>
                    {cve.impact_score.toFixed(1)}
                  </div>
                </div>
              )}
              {cve.modified && (
                <div style={{ marginLeft: "auto" }}>
                  <div style={{ fontSize: 5.5, color: "#2a3345", letterSpacing: 1, marginBottom: 3 }}>MODIFICADO</div>
                  <div style={{ fontSize: 8, color: "#3a4555" }}>{cve.modified}</div>
                </div>
              )}
            </div>
          )}

          {/* Affected products */}
          {cve.technologies?.length > 0 && (
            <div style={{ marginBottom: 10 }}>
              <div style={{ fontSize: 6, color: "#2a3345", letterSpacing: 1.5, fontWeight: 700, marginBottom: 6 }}>
                PRODUCTOS AFECTADOS ({cve.technologies.length}) — click para buscar prospectos
              </div>
              <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
                {cve.technologies.map((t, i) => {
                  const product = t.includes(":") ? t.split(":")[1] : t;
                  return (
                    <button key={i}
                      onClick={() => onHunt(product, cve.id)}
                      style={{ fontSize: 6.5, background: "#0a84ff0c", border: "1px solid #0a84ff28",
                               color: "#0a84ff", borderRadius: 3, padding: "2px 7px",
                               cursor: "pointer", fontFamily: "inherit",
                               transition: "all .1s" }}
                      onMouseEnter={e => { e.currentTarget.style.background = "#0a84ff20"; }}
                      onMouseLeave={e => { e.currentTarget.style.background = "#0a84ff0c"; }}
                      title={`Buscar empresas que usan ${product}`}>
                      {t}
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          {/* References */}
          {cve.refs?.length > 0 && (
            <div style={{ marginBottom: 12 }}>
              <div style={{ fontSize: 6, color: "#2a3345", letterSpacing: 1.5, fontWeight: 700, marginBottom: 5 }}>
                REFERENCIAS ({cve.refs.length})
              </div>
              {cve.refs.map((r, i) => (
                <div key={i}
                     onClick={() => navigator.clipboard?.writeText(r).catch(() => {})}
                     title="Click para copiar"
                     style={{ fontSize: 6.5, color: "#0a84ff55", wordBreak: "break-all",
                              lineHeight: 1.9, cursor: "pointer",
                              padding: "1px 0",
                              borderBottom: i < cve.refs.length - 1 ? "1px solid #070c12" : "none" }}>
                  {r}
                </div>
              ))}
            </div>
          )}

          {/* Action row */}
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
            {cve.technologies?.length > 0 && (
              <button
                onClick={() => {
                  const tech = cve.technologies[0];
                  const product = tech.includes(":") ? tech.split(":")[1] : tech;
                  onHunt(product, cve.id);
                }}
                style={{ fontSize: 7, padding: "4px 11px", background: "#0a84ff14",
                         border: "1px solid #0a84ff44", borderRadius: 4, color: "#0a84ff",
                         cursor: "pointer", letterSpacing: 0.5, fontFamily: "inherit" }}>
                ◈ BUSCAR PROSPECTOS
              </button>
            )}
            <button
              onClick={() => onAddExp(cve)}
              style={{ fontSize: 7, padding: "4px 11px", background: "#32d74b12",
                       border: "1px solid #32d74b40", borderRadius: 4, color: "#32d74b",
                       cursor: "pointer", letterSpacing: 0.5, fontFamily: "inherit" }}>
              + EXPEDIENTE
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

function HitCard({ hit, onScan }) {
  return (
    <div style={{ background: "#04060d", border: "1px solid #0f1520", borderRadius: 6,
                  padding: "8px 10px", marginBottom: 4,
                  display: "flex", alignItems: "center", gap: 10 }}>
      <div style={{ flex: 1, minWidth: 0 }}>
        <div style={{ fontSize: 9, fontWeight: 700, color: "#32d74b" }}>{hit.domain}</div>
        <div style={{ fontSize: 7, color: "#4a5568", marginTop: 2, lineHeight: 1.4, wordBreak: "break-word" }}>
          {hit.snippet.slice(0, 100)}
        </div>
      </div>
      <div style={{ display: "flex", gap: 5, flexShrink: 0 }}>
        <button
          onClick={() => onScan(hit.domain)}
          style={{ fontSize: 7, padding: "3px 8px",
                   background: "#32d74b18", border: "1px solid #32d74b40",
                   borderRadius: 4, color: "#32d74b", cursor: "pointer",
                   letterSpacing: 0.5, fontFamily: "inherit" }}>
          AUDITAR
        </button>
      </div>
    </div>
  );
}

export default function LeadHunter() {
  const { setActiveTarget, addTarget, addCve, addFinding, setBoardOpen, launchTool } = useWorkspace();
  const [tab,         setTab]         = useState("cves");
  const [cves,        setCves]        = useState([]);
  const [loadingCve,  setLoadingCve]  = useState(false);
  const [days,        setDays]        = useState(7);
  const [minScore,    setMinScore]    = useState(7);
  const [cveError,    setCveError]    = useState("");

  const [huntTech,    setHuntTech]    = useState("");
  const [huntGeo,     setHuntGeo]     = useState(".do");
  const [hits,        setHits]        = useState([]);
  const [huntCve,     setHuntCve]     = useState("");
  const [loadingHunt, setLoadingHunt] = useState(false);

  const S = { width: "100%", background: "#04060d", border: "1px solid #1a2540",
              borderRadius: 5, padding: "6px 8px", color: "#c8ccd4",
              fontSize: 9, fontFamily: "inherit", outline: "none" };
  const L = { fontSize: 7, color: "#4a5568", letterSpacing: 1, marginBottom: 4, display: "block" };
  const TabBtn = (active) => ({
    padding: "5px 14px", fontSize: 8, letterSpacing: 1, fontWeight: 700,
    background: active ? "#0a84ff18" : "transparent",
    border: `1px solid ${active ? "#0a84ff60" : "#0f1520"}`,
    borderRadius: 4, color: active ? "#0a84ff" : "#4a5568",
    cursor: "pointer", fontFamily: "inherit",
  });

  async function loadCves() {
    setLoadingCve(true);
    setCves([]);
    setCveError("");
    try {
      const r = await fetch(`${AI}/api/leads/cve-feed?days=${days}&min_score=${minScore}`);
      const d = await r.json();
      if (d.error) setCveError(d.error);
      setCves(d.cves || []);
    } catch(e) { setCveError(String(e)); }
    setLoadingCve(false);
  }

  async function hunt(tech, cveId = "") {
    if (!tech.trim()) return;
    setLoadingHunt(true);
    setHits([]);
    setHuntTech(tech);
    setHuntCve(cveId);
    setTab("hunt");
    try {
      const r = await fetch(`${AI}/api/leads/tech-hunt`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ technology: tech, geo: huntGeo, limit: 30 }),
      });
      const d = await r.json();
      setHits(d.hits || []);
    } catch { }
    setLoadingHunt(false);
  }

  function addToExpediente(cve) {
    addCve({
      cveId:    cve.id,
      cvss:     cve.score,
      severity: cve.severity,
      desc:     cve.description?.slice(0, 120),
      tech:     cve.technologies?.[0] || "",
      targetId: "global",
    });
    if (cve.known_exploited) {
      addFinding({
        severity: "CRITICAL",
        type:     "known-exploited",
        detail:   `${cve.id} está en CISA KEV — activamente explotado`,
        url:      `https://nvd.nist.gov/vuln/detail/${cve.id}`,
      });
    }
    setBoardOpen(true);
  }

  function scanTarget(domain) {
    addTarget({ value: domain, type: "domain", addedFrom: "lead-hunter" });
    setActiveTarget(domain);
    launchTool("payment", { value: domain });
  }

  return (
    <div style={{ height: "100%", display: "flex", flexDirection: "column",
                  background: "#060810", color: "#c8ccd4",
                  fontFamily: "'IBM Plex Mono',monospace", overflow: "hidden" }}>

      {/* Tabs */}
      <div style={{ display: "flex", gap: 6, padding: "10px 20px",
                    borderBottom: "1px solid #0b0f1a", flexShrink: 0 }}>
        <button style={TabBtn(tab === "cves")} onClick={() => setTab("cves")}>CVE MONITOR</button>
        <button style={TabBtn(tab === "hunt")} onClick={() => setTab("hunt")}>TECH HUNTER</button>
        {cves.length > 0 && (
          <span style={{ marginLeft: "auto", fontSize: 7, color: "#2a3345",
                         display: "flex", alignItems: "center", gap: 4 }}>
            <span style={{ color: "#0a84ff" }}>{cves.length}</span> CVEs cargados
          </span>
        )}
      </div>

      {/* Content */}
      <div style={{ flex: 1, overflow: "auto", padding: "14px 16px" }}>

        {/* ── CVE MONITOR ── */}
        {tab === "cves" && (
          <>
            <div style={{ display: "flex", gap: 10, marginBottom: 14, alignItems: "flex-end" }}>
              <div style={{ flex: 1 }}>
                <label style={L}>DÍAS ATRÁS</label>
                <select value={days} onChange={e => setDays(+e.target.value)} style={S}>
                  <option value={3}>3 días</option>
                  <option value={7}>7 días</option>
                  <option value={14}>14 días</option>
                  <option value={30}>30 días</option>
                </select>
              </div>
              <div style={{ flex: 1 }}>
                <label style={L}>CVSS MÍNIMO</label>
                <select value={minScore} onChange={e => setMinScore(+e.target.value)} style={S}>
                  <option value={7}>7.0+</option>
                  <option value={8}>8.0+</option>
                  <option value={9}>9.0+ (Críticos)</option>
                </select>
              </div>
              <button
                onClick={loadCves}
                disabled={loadingCve}
                style={{ padding: "6px 18px", fontSize: 8, fontWeight: 700, letterSpacing: 1,
                         background: loadingCve ? "#0a84ff08" : "#0a84ff1c",
                         border: "1px solid #0a84ff50", borderRadius: 5,
                         color: "#0a84ff", cursor: loadingCve ? "not-allowed" : "pointer",
                         fontFamily: "inherit" }}>
                {loadingCve ? "CARGANDO..." : "CARGAR CVEs"}
              </button>
            </div>

            {cveError && (
              <div style={{ fontSize: 7, color: "#ff2d55", background: "#ff2d5508",
                            border: "1px solid #ff2d5520", borderRadius: 4,
                            padding: "6px 10px", marginBottom: 10 }}>
                Error NVD: {cveError}
              </div>
            )}

            {cves.length === 0 && !loadingCve && !cveError && (
              <div style={{ textAlign: "center", color: "#2a3345", fontSize: 8,
                            padding: "50px 0", letterSpacing: 1 }}>
                Presiona CARGAR CVEs para obtener vulnerabilidades recientes del NVD
              </div>
            )}

            {cves.map(cve => (
              <CveCard
                key={cve.id}
                cve={cve}
                onHunt={(tech, id) => hunt(tech, id)}
                onAddExp={addToExpediente}
              />
            ))}
          </>
        )}

        {/* ── TECH HUNTER ── */}
        {tab === "hunt" && (
          <>
            <div style={{ display: "flex", gap: 10, marginBottom: 14, alignItems: "flex-end" }}>
              <div style={{ flex: 2 }}>
                <label style={L}>TECNOLOGÍA A BUSCAR</label>
                <input
                  value={huntTech}
                  onChange={e => setHuntTech(e.target.value)}
                  onKeyDown={e => e.key === "Enter" && hunt(huntTech)}
                  placeholder="WooCommerce, Shopify, PrestaShop, Magento..."
                  style={S}
                />
              </div>
              <div style={{ flex: 1 }}>
                <label style={L}>FILTRO GEO</label>
                <input
                  value={huntGeo}
                  onChange={e => setHuntGeo(e.target.value)}
                  placeholder=".do"
                  style={S}
                />
              </div>
              <button
                onClick={() => hunt(huntTech)}
                disabled={loadingHunt || !huntTech.trim()}
                style={{ padding: "6px 16px", fontSize: 8, fontWeight: 700, letterSpacing: 1,
                         background: "#32d74b18", border: "1px solid #32d74b50",
                         borderRadius: 5, color: "#32d74b", fontFamily: "inherit",
                         cursor: loadingHunt || !huntTech.trim() ? "not-allowed" : "pointer" }}>
                {loadingHunt ? "BUSCANDO..." : "BUSCAR"}
              </button>
            </div>

            {huntCve && (
              <div style={{ fontSize: 7, color: "#0a84ff", background: "#0a84ff08",
                            border: "1px solid #0a84ff1e", borderRadius: 4,
                            padding: "5px 10px", marginBottom: 10, letterSpacing: 0.5 }}>
                Buscando prospectos para <span style={{ color: "#ff9f0a" }}>{huntCve}</span> → tech: {huntTech}
              </div>
            )}

            {hits.length === 0 && !loadingHunt && (
              <div style={{ textAlign: "center", color: "#2a3345", fontSize: 8,
                            padding: "50px 0", letterSpacing: 1 }}>
                Busca una tecnología o haz click en un producto afectado de un CVE
              </div>
            )}

            {loadingHunt && (
              <div style={{ textAlign: "center", color: "#0a84ff", fontSize: 8,
                            padding: "40px 0", letterSpacing: 1 }}>
                Rastreando la web...
              </div>
            )}

            {hits.length > 0 && (
              <div style={{ fontSize: 7, color: "#2a3345", marginBottom: 10, letterSpacing: 0.5 }}>
                <span style={{ color: "#32d74b" }}>{hits.length}</span> PROSPECTOS — click AUDITAR para payment analysis
              </div>
            )}

            {hits.map((hit, i) => (
              <HitCard key={i} hit={hit} onScan={scanTarget} />
            ))}
          </>
        )}
      </div>
    </div>
  );
}
