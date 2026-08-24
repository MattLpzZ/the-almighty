import { useState, useRef } from "react";
import { useWorkspace } from "../context/WorkspaceContext.jsx";

const AI = "http://localhost:7860";

const TECH_COLORS = {
  WordPress: "#21759b", WooCommerce: "#96588a", Shopify: "#96bf48",
  PrestaShop: "#df0067", Magento: "#f26322", Drupal: "#0678be",
  Joomla: "#f44321", Laravel: "#ff2d20", Django: "#092e20",
  "Next.js": "#000000", "Nuxt.js": "#00dc82", React: "#61dafb",
  "Vue.js": "#42b883", Angular: "#dd0031",
  Nginx: "#009639", Apache: "#d22128", IIS: "#0078d4",
  Cloudflare: "#f48120", PHP: "#8892bf", "ASP.NET": "#512bd4",
  "Node.js": "#339933", Stripe: "#635bff", PayPal: "#009cde",
};
const techColor = t => TECH_COLORS[t] || "#4a5568";

const GW_RISK = {
  "Stripe": "high",      "Adyen": "high",        "Checkout.com": "high",
  "Braintree": "medium", "PayPal": "medium",     "Shopify Payments": "medium",
  "WooCommerce Pay": "low", "MercadoPago": "low", "PayU": "low",
  "Azul / CardNet": "critical", "Conekta": "low", "OpenPay": "low",
  "Culqi": "low", "PlacetoPay": "low", "2Checkout": "low",
};
const gwRiskColor = gw => ({ critical: "#ff2d55", high: "#ffd60a", medium: "#ff9f0a", low: "#32d74b" })[GW_RISK[gw] || "low"];

const PHASES = [
  { id: "dns",      label: "DNS"      },
  { id: "fetch",    label: "HTTP"     },
  { id: "whois",    label: "WHOIS"    },
  { id: "tech",     label: "Stack"    },
  { id: "gateways", label: "Gateways" },
  { id: "shipping", label: "Shipping" },
  { id: "exposed",  label: "Exposed"  },
  { id: "contacts", label: "Contacts" },
  { id: "cves",     label: "CVEs"     },
];

const SHIPPING_COLOR = { "FedEx": "#4d148c", "UPS": "#ffb500", "DHL": "#d40511", "USPS": "#004b87",
  "Correos": "#ffd700", "Chilexpress": "#e4001c", "Coordinadora": "#0066b2",
  "Domina": "#00843d", "Olva": "#0072bc", "ShipStation": "#0066cc", "EasyPost": "#2254c4",
  "Shippo": "#0099ff" };

const SEV_COLOR = { CRITICAL: "#ff2d55", HIGH: "#ff9f0a", MEDIUM: "#ffd60a", LOW: "#32d74b" };

export default function TargetProfiler() {
  const { setActiveTarget, addTarget, addCve, addFinding, launchTool, setBoardOpen } = useWorkspace();

  const [domain,    setDomain]    = useState("");
  const [running,   setRunning]   = useState(false);
  const [phase,     setPhase]     = useState("");
  const [done,      setDone]      = useState(false);
  const [donePhases,setDonePhases]= useState([]);

  const [dns,       setDns]       = useState(null);
  const [fetchInfo, setFetchInfo] = useState(null);
  const [techs,     setTechs]     = useState([]);
  const [gateways,  setGateways]  = useState([]);
  const [cves,      setCves]      = useState([]);
  const [summary,   setSummary]   = useState(null);
  const [whois,     setWhois]     = useState(null);
  const [exposed,   setExposed]   = useState(null);
  const [contacts,  setContacts]  = useState(null);
  const [shipping,  setShipping]  = useState(null);
  const [history,   setHistory]   = useState(() => {
    try { return JSON.parse(localStorage.getItem("profiler_history") || "[]"); } catch { return []; }
  });
  const [showHistory, setShowHistory] = useState(false);

  const abortRef = useRef(null);

  function reset() {
    setDone(false); setPhase(""); setDonePhases([]);
    setDns(null); setFetchInfo(null); setTechs([]); setGateways([]); setCves([]);
    setSummary(null); setWhois(null); setExposed(null); setContacts(null); setShipping(null);
  }

  function addToHistory(d) {
    const entry = { domain: d, ts: Date.now() };
    setHistory(prev => {
      const next = [entry, ...prev.filter(h => h.domain !== d)].slice(0, 30);
      try { localStorage.setItem("profiler_history", JSON.stringify(next)); } catch {}
      return next;
    });
  }

  async function run() {
    if (!domain.trim() || running) return;
    const d = domain.trim().replace(/^https?:\/\//, "").split("/")[0];
    reset();
    setRunning(true);
    addToHistory(d);
    abortRef.current?.abort();
    const ctrl = new AbortController();
    abortRef.current = ctrl;

    try {
      const resp = await fetch(`${AI}/api/target/profile`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ domain: d }),
        signal: ctrl.signal,
      });
      const reader  = resp.body.getReader();
      const decoder = new TextDecoder();
      let buf = "";

      while (true) {
        const { done: dv, value } = await reader.read();
        if (dv) break;
        buf += decoder.decode(value, { stream: true });
        const parts = buf.split("\n");
        buf = parts.pop();
        for (const part of parts) {
          if (!part.startsWith("data: ")) continue;
          let ev; try { ev = JSON.parse(part.slice(6)); } catch { continue; }
          switch (ev.type) {
            case "phase":      setPhase(ev.phase); break;
            case "dns":        setDns(ev.data);     setDonePhases(p => [...p, "dns"]); break;
            case "fetch":      setFetchInfo({ url: ev.url, status: ev.status }); setDonePhases(p => [...p, "fetch"]); break;
            case "whois":      setWhois(ev.data);   setDonePhases(p => [...p, "whois"]); break;
            case "tech":       setTechs(ev.techs || []);   setDonePhases(p => [...p, "tech"]); break;
            case "gateways":   setGateways(ev.gateways || []); setDonePhases(p => [...p, "gateways"]); break;
            case "shipping":   setShipping(ev.providers || []); setDonePhases(p => [...p, "shipping"]); break;
            case "exposed":    setExposed(ev.paths || []);  setDonePhases(p => [...p, "exposed"]); break;
            case "contacts":   setContacts(ev.data || {}); setDonePhases(p => [...p, "contacts"]); break;
            case "cves":       setCves(ev.cves || []);  setDonePhases(p => [...p, "cves"]); break;
            case "summary":    setSummary(ev); break;
            case "done":       setDone(true); break;
          }
        }
      }
    } catch (e) {
      if (e.name !== "AbortError") console.error(e);
    }
    setRunning(false);
  }

  function saveToExpediente() {
    const d = domain.trim().replace(/^https?:\/\//, "").split("/")[0];
    addTarget({ value: d, type: "domain", addedFrom: "target-profiler" });
    setActiveTarget(d);
    gateways.forEach(gw => {
      const risk = GW_RISK[gw] || "medium";
      if (risk === "critical" || risk === "low") {
        addFinding({ detail: `Gateway detectada: ${gw}`, severity: risk === "critical" ? "critical" : "info", target: d, type: "gateway" });
      }
    });
    cves.forEach(c => {
      addCve({ cveId: c.id, cvss: c.score, targetId: d });
    });
    setBoardOpen(true);
  }

  const riskColor = summary
    ? summary.risk_score < 40 ? "#ff2d55" : summary.risk_score < 60 ? "#ff9f0a" : summary.risk_score < 80 ? "#ffd60a" : "#32d74b"
    : "#4a5568";

  const S = {
    background: "#04060d", border: "1px solid #1a2540",
    borderRadius: 5, padding: "7px 10px", color: "#c8ccd4",
    fontSize: 10, fontFamily: "inherit", outline: "none",
  };

  return (
    <div style={{ height: "100%", display: "flex", flexDirection: "column",
                  background: "#060810", color: "#c8ccd4",
                  fontFamily: "'IBM Plex Mono',monospace", overflow: "hidden" }}>

      {/* Input bar */}
      <div style={{ padding: "12px 20px", borderBottom: "1px solid #0b0f1a",
                    display: "flex", gap: 10, alignItems: "center" }}>
        <input
          value={domain}
          onChange={e => setDomain(e.target.value)}
          onKeyDown={e => e.key === "Enter" && run()}
          placeholder="dominio.com  o  https://tienda.com.do"
          style={{ ...S, flex: 1 }}
        />
        <button
          onClick={run}
          disabled={running || !domain.trim()}
          style={{ padding: "7px 20px", fontSize: 9, fontWeight: 700, letterSpacing: 1,
                   background: running ? "#32d74b10" : "#32d74b20",
                   border: "1px solid #32d74b60", borderRadius: 5,
                   color: "#32d74b", cursor: running || !domain.trim() ? "not-allowed" : "pointer" }}>
          {running ? "ANALIZANDO..." : "ANALIZAR"}
        </button>
        {done && (
          <>
            <button onClick={saveToExpediente}
                    style={{ padding: "7px 14px", fontSize: 8, fontWeight: 700, letterSpacing: 1,
                             background: "#0a84ff14", border: "1px solid #0a84ff40",
                             borderRadius: 5, color: "#0a84ff", cursor: "pointer" }}>
              + EXPEDIENTE
            </button>
            <button onClick={() => launchTool("payment", { value: domain })}
                    style={{ padding: "7px 14px", fontSize: 8, fontWeight: 700, letterSpacing: 1,
                             background: "#ff9f0a14", border: "1px solid #ff9f0a40",
                             borderRadius: 5, color: "#ff9f0a", cursor: "pointer" }}>
              → AUDITAR PAYMENT
            </button>
            <button onClick={() => launchTool("pitch", { value: domain })}
                    style={{ padding: "7px 14px", fontSize: 8, fontWeight: 700, letterSpacing: 1,
                             background: "#bf5af214", border: "1px solid #bf5af240",
                             borderRadius: 5, color: "#bf5af2", cursor: "pointer" }}>
              → PITCH
            </button>
          </>
        )}
      </div>

      {/* Progress phases */}
      {(running || done) && (
        <div style={{ padding: "8px 20px", borderBottom: "1px solid #0b0f1a",
                      display: "flex", gap: 6, alignItems: "center" }}>
          {PHASES.map(p => {
            const isDone    = donePhases.includes(p.id);
            const isActive  = phase === p.id && !isDone;
            const color     = isDone ? "#32d74b" : isActive ? "#ffd60a" : "#2a3345";
            return (
              <div key={p.id} style={{ display: "flex", alignItems: "center", gap: 4 }}>
                <span style={{ width: 6, height: 6, borderRadius: "50%", background: color,
                               boxShadow: isActive ? `0 0 6px ${color}` : "none",
                               flexShrink: 0 }} />
                <span style={{ fontSize: 7, color, letterSpacing: 0.5 }}>{p.label}</span>
                {p.id !== "cves" && (
                  <span style={{ fontSize: 7, color: "#1a2540", margin: "0 2px" }}>→</span>
                )}
              </div>
            );
          })}
        </div>
      )}

      {/* Results */}
      <div style={{ flex: 1, overflow: "auto", padding: "16px 20px", display: "flex", flexDirection: "column", gap: 14 }}>

        {/* Empty state */}
        {!running && !done && (
          <div style={{ textAlign: "center", padding: "60px 0", color: "#2a3345", lineHeight: 2 }}>
            <div style={{ fontSize: 32, marginBottom: 10, opacity: 0.3 }}>⊙</div>
            <div style={{ fontSize: 9, letterSpacing: 1 }}>
              Ingresa un dominio para obtener el expediente completo:<br />
              <span style={{ color: "#1a2540" }}>tecnología · pasarelas · CVEs activos</span>
            </div>
          </div>
        )}

        {/* ── SUMMARY CARD ── */}
        {summary && (
          <div style={{ background: "#04060d", border: `1px solid ${riskColor}22`,
                        borderRadius: 8, padding: "14px 16px",
                        display: "flex", gap: 20, alignItems: "center" }}>
            <div style={{ textAlign: "center", flexShrink: 0 }}>
              <div style={{ fontSize: 36, fontFamily: "'Orbitron'", fontWeight: 900,
                            color: riskColor, textShadow: `0 0 20px ${riskColor}50`,
                            lineHeight: 1 }}>{summary.risk_score}</div>
              <div style={{ fontSize: 6, color: riskColor, letterSpacing: 2, marginTop: 2 }}>RISK / 100</div>
            </div>
            <div style={{ flex: 1 }}>
              <div style={{ fontSize: 11, fontWeight: 700, color: "#e5e5e7", marginBottom: 4 }}>
                {summary.domain}
                {dns?.ip && <span style={{ fontSize: 8, color: "#4a5568", marginLeft: 8 }}>{dns.ip}</span>}
              </div>
              <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                <span style={{ fontSize: 7, color: "#0a84ff", background: "#0a84ff14", border: "1px solid #0a84ff30", borderRadius: 3, padding: "2px 7px" }}>
                  {summary.tech_count} tecnologías
                </span>
                <span style={{ fontSize: 7, color: "#ff9f0a", background: "#ff9f0a14", border: "1px solid #ff9f0a30", borderRadius: 3, padding: "2px 7px" }}>
                  {summary.gw_count} pasarelas
                </span>
                <span style={{ fontSize: 7, color: "#ff2d55", background: "#ff2d5514", border: "1px solid #ff2d5530", borderRadius: 3, padding: "2px 7px" }}>
                  {summary.cve_count} CVEs (7.0+)
                </span>
                {fetchInfo?.url && (
                  <span style={{ fontSize: 7, color: "#4a5568" }}>{fetchInfo.url.slice(0, 50)}</span>
                )}
              </div>
            </div>
          </div>
        )}

        {/* ── TECH STACK ── */}
        {(techs.length > 0 || (running && phase === "tech")) && (
          <div>
            <div style={{ fontSize: 7, color: "#4a5568", letterSpacing: 1.5, marginBottom: 8, fontWeight: 700 }}>
              TECH STACK DETECTADO
            </div>
            <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
              {techs.map(t => (
                <div key={t} style={{ background: `${techColor(t)}15`, border: `1px solid ${techColor(t)}40`,
                                       borderRadius: 6, padding: "5px 10px",
                                       display: "flex", alignItems: "center", gap: 6 }}>
                  <span style={{ width: 6, height: 6, borderRadius: "50%", background: techColor(t), flexShrink: 0 }} />
                  <span style={{ fontSize: 9, color: "#c8ccd4", fontWeight: 600 }}>{t}</span>
                </div>
              ))}
              {techs.length === 0 && running && (
                <span style={{ fontSize: 8, color: "#2a3345" }}>Detectando...</span>
              )}
            </div>
          </div>
        )}

        {/* ── GATEWAYS ── */}
        {(gateways.length > 0 || (done && gateways.length === 0 && donePhases.includes("gateways"))) && (
          <div>
            <div style={{ fontSize: 7, color: "#4a5568", letterSpacing: 1.5, marginBottom: 8, fontWeight: 700 }}>
              PASARELAS DE PAGO DETECTADAS
            </div>
            {gateways.length === 0 ? (
              <div style={{ fontSize: 8, color: "#2a3345", padding: "6px 0" }}>
                No se detectaron pasarelas en el HTML público. Puede estar protegida por JS lazy-load.
              </div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
                {gateways.map(gw => {
                  const risk  = GW_RISK[gw] || "medium";
                  const color = gwRiskColor(gw);
                  return (
                    <div key={gw} style={{ background: `${color}0a`, border: `1px solid ${color}25`,
                                           borderLeft: `3px solid ${color}`,
                                           borderRadius: 5, padding: "7px 10px",
                                           display: "flex", alignItems: "center", gap: 10 }}>
                      <span style={{ fontSize: 9, fontWeight: 700, color: "#c8ccd4", flex: 1 }}>{gw}</span>
                      <span style={{ fontSize: 6, color, background: `${color}18`, border: `1px solid ${color}30`,
                                     borderRadius: 3, padding: "1px 6px", fontWeight: 700, letterSpacing: 1 }}>
                        {risk.toUpperCase()}
                      </span>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}

        {/* ── CVEs ── */}
        {(cves.length > 0 || (running && phase === "cves")) && (
          <div>
            <div style={{ fontSize: 7, color: "#4a5568", letterSpacing: 1.5, marginBottom: 8, fontWeight: 700 }}>
              CVEs ACTIVOS — TECNOLOGÍAS DETECTADAS (12 meses)
            </div>
            {cves.length === 0 && running ? (
              <span style={{ fontSize: 8, color: "#2a3345" }}>Consultando NVD...</span>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
                {cves.map(c => {
                  const color = c.score >= 9 ? "#ff2d55" : c.score >= 7 ? "#ff9f0a" : "#ffd60a";
                  return (
                    <div key={c.id} style={{ background: "#04060d", border: `1px solid ${color}22`,
                                              borderLeft: `3px solid ${color}`,
                                              borderRadius: 5, padding: "8px 10px" }}>
                      <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 4 }}>
                        <span style={{ fontSize: 9, fontWeight: 700, color: "#e5e5e7", fontFamily: "'Orbitron'", letterSpacing: 0.5 }}>{c.id}</span>
                        <span style={{ fontSize: 6, color, background: `${color}18`, border: `1px solid ${color}30`,
                                       borderRadius: 3, padding: "1px 5px", fontWeight: 700 }}>
                          {c.score} {c.severity}
                        </span>
                        <span style={{ fontSize: 7, color: "#0a84ff", background: "#0a84ff14",
                                       border: "1px solid #0a84ff30", borderRadius: 3, padding: "1px 5px" }}>
                          {c.tech}
                        </span>
                      </div>
                      <div style={{ fontSize: 7, color: "#6a7585", lineHeight: 1.5 }}>
                        {c.description}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}

        {done && cves.length === 0 && donePhases.includes("cves") && (
          <div style={{ fontSize: 8, color: "#32d74b", padding: "6px 0" }}>
            Sin CVEs críticos en el último año para las tecnologías detectadas.
          </div>
        )}
      </div>
    </div>
  );
}
