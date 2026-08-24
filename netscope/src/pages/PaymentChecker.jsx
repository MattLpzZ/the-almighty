import { useState, useEffect } from "react";
import { useWorkspace } from "../context/WorkspaceContext.jsx";

const AI = "http://localhost:7860";

const SEV = {
  critical: { color: "#ff2d55", label: "CRÍTICO" },
  high:     { color: "#ff9f0a", label: "ALTO"    },
  medium:   { color: "#ffd60a", label: "MEDIO"   },
  low:      { color: "#32d74b", label: "BAJO"    },
  info:     { color: "#4a5568", label: "INFO"    },
};

function RiskGauge({ score }) {
  const color = score < 40 ? "#ff2d55" : score < 60 ? "#ff9f0a" : score < 80 ? "#ffd60a" : "#32d74b";
  const label = score < 40 ? "CRÍTICO" : score < 60 ? "ALTO" : score < 80 ? "MEDIO" : "BAJO";
  return (
    <div style={{ display: "flex", flexDirection: "column", alignItems: "center", gap: 2 }}>
      <div style={{ fontSize: 32, fontFamily: "'Orbitron',monospace", fontWeight: 900,
                    color, textShadow: `0 0 16px ${color}60` }}>{score}</div>
      <div style={{ fontSize: 6, color, letterSpacing: 3, fontWeight: 700 }}>{label}</div>
      <div style={{ fontSize: 6, color: "#2a3345", letterSpacing: 1 }}>RISK / 100</div>
    </div>
  );
}

function FindingRow({ f }) {
  const [exp, setExp] = useState(false);
  if (f.severity === "info" && !f.detail.includes("VULN") && !f.detail.includes("ok")) return null;
  const s = SEV[f.severity] || SEV.info;
  return (
    <div style={{ background: "#04060d", border: `1px solid ${s.color}22`,
                  borderLeft: `3px solid ${s.color}`, borderRadius: 5,
                  padding: "8px 10px", marginBottom: 5, cursor: "pointer" }}
         onClick={() => setExp(v => !v)}>
      <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
        <span style={{ fontSize: 6, fontWeight: 700, letterSpacing: 1.5,
                       color: s.color, background: `${s.color}18`,
                       border: `1px solid ${s.color}30`,
                       borderRadius: 3, padding: "1px 5px", flexShrink: 0 }}>{s.label}</span>
        <span style={{ fontSize: 8, color: "#c8ccd4", flex: 1 }}>{f.detail}</span>
        <span style={{ fontSize: 7, color: "#2a3345" }}>{exp ? "▲" : "▼"}</span>
      </div>
      {exp && f.impact && (
        <div style={{ marginTop: 8, fontSize: 7, color: "#6a7585",
                      lineHeight: 1.6, paddingTop: 6,
                      borderTop: "1px solid #0b0f1a" }}>
          <span style={{ color: s.color, fontWeight: 700 }}>Impacto: </span>{f.impact}
        </div>
      )}
    </div>
  );
}

function CardGenPanel() {
  const [bin,      setBin]      = useState("");
  const [qty,      setQty]      = useState(10);
  const [cards,    setCards]    = useState([]);
  const [loading,  setLoading]  = useState(false);
  const [copied,   setCopied]   = useState(false);

  const S = { width: "100%", background: "#04060d", border: "1px solid #1a2540",
              borderRadius: 5, padding: "6px 8px", color: "#c8ccd4",
              fontSize: 9, fontFamily: "inherit" };
  const L = { fontSize: 8, color: "#4a5568", letterSpacing: 1, marginBottom: 4, display: "block" };

  async function generate() {
    if (!bin.trim()) return;
    setLoading(true);
    setCards([]);
    try {
      const r = await fetch(`${AI}/api/payment/cardgen`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ bin: bin.trim(), quantity: qty }),
      });
      const d = await r.json();
      if (d.error) { setCards([]); }
      else { setCards(d.cards || []); }
    } catch { }
    setLoading(false);
  }

  function copyAll() {
    navigator.clipboard.writeText(cards.join("\n"));
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  }

  function formatCard(n) {
    return n.replace(/(\d{4})(?=\d)/g, "$1 ");
  }

  return (
    <div style={{ background: "#04060d", border: "1px solid #ffd60a22",
                  borderRadius: 8, padding: "14px 16px" }}>
      <div style={{ fontSize: 8, color: "#ffd60a", fontWeight: 700,
                    letterSpacing: 1.5, marginBottom: 12 }}>
        ▣ CARD GENERATOR — Rate Limit Testing
      </div>
      <div style={{ fontSize: 7, color: "#4a5568", lineHeight: 1.6, marginBottom: 12 }}>
        Genera números Luhn-válidos para testear rate limiting y bot detection en pasarelas.
        Los números son inválidos en producción — solo para medir cuántos intentos bloquea el checkout.
      </div>
      <div style={{ display: "flex", gap: 10, marginBottom: 10 }}>
        <div style={{ flex: 2 }}>
          <label style={L}>BIN (primeros 6-8 dígitos)</label>
          <input value={bin} onChange={e => setBin(e.target.value.replace(/\D/g, "").slice(0, 8))}
                 placeholder="411111" style={S} maxLength={8} />
        </div>
        <div style={{ flex: 1 }}>
          <label style={L}>CANTIDAD</label>
          <select value={qty} onChange={e => setQty(+e.target.value)} style={S}>
            {[5, 10, 20, 50, 100].map(n => <option key={n} value={n}>{n}</option>)}
          </select>
        </div>
        <div style={{ display: "flex", alignItems: "flex-end" }}>
          <button onClick={generate} disabled={loading || !bin.trim()}
                  style={{ padding: "6px 14px", fontSize: 8, fontWeight: 700, letterSpacing: 1,
                           background: "#ffd60a20", border: "1px solid #ffd60a50",
                           borderRadius: 5, color: "#ffd60a",
                           cursor: loading || !bin.trim() ? "not-allowed" : "pointer" }}>
            {loading ? "..." : "GENERAR"}
          </button>
        </div>
      </div>

      {cards.length > 0 && (
        <div>
          <div style={{ display: "flex", justifyContent: "space-between",
                        alignItems: "center", marginBottom: 6 }}>
            <span style={{ fontSize: 7, color: "#4a5568" }}>{cards.length} números generados</span>
            <button onClick={copyAll}
                    style={{ fontSize: 7, padding: "2px 8px", background: copied ? "#32d74b20" : "#0a84ff14",
                             border: `1px solid ${copied ? "#32d74b40" : "#0a84ff30"}`,
                             borderRadius: 3, color: copied ? "#32d74b" : "#0a84ff", cursor: "pointer" }}>
              {copied ? "COPIADO" : "COPIAR TODO"}
            </button>
          </div>
          <div style={{ background: "#020409", border: "1px solid #0f1520", borderRadius: 5,
                        padding: "8px", maxHeight: 140, overflowY: "auto",
                        fontFamily: "monospace", fontSize: 8 }}>
            {cards.map((c, i) => (
              <div key={i} style={{ color: "#32d74b", padding: "1px 0", letterSpacing: 1 }}>
                {formatCard(c)}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

export default function PaymentChecker({ onBack }) {
  const { activeTarget, addFinding, addTarget } = useWorkspace();
  const [url,       setUrl]       = useState("");
  const [deep,      setDeep]      = useState(true);
  const [loading,   setLoading]   = useState(false);
  const [result,    setResult]    = useState(null);
  const [tab,       setTab]       = useState("audit");

  // Pre-fill URL from workspace active target
  useEffect(() => {
    if (activeTarget && !url) {
      const u = activeTarget.startsWith("http") ? activeTarget : `https://${activeTarget}`;
      setUrl(u);
    }
  }, [activeTarget]);

  const S = { width: "100%", background: "#04060d", border: "1px solid #1a2540",
              borderRadius: 5, padding: "6px 8px", color: "#c8ccd4",
              fontSize: 9, fontFamily: "inherit" };
  const L = { fontSize: 8, color: "#4a5568", letterSpacing: 1, marginBottom: 4, display: "block" };
  const Btn = (active) => ({
    padding: "5px 14px", fontSize: 8, letterSpacing: 1, fontWeight: 700,
    background: active ? "#ff9f0a20" : "transparent",
    border: `1px solid ${active ? "#ff9f0a" : "#0f1520"}`,
    borderRadius: 4, color: active ? "#ff9f0a" : "#4a5568",
    cursor: "pointer",
  });

  async function runAudit() {
    if (!url.trim()) return;
    setLoading(true);
    setResult(null);
    try {
      const r = await fetch(`${AI}/api/payment/check`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: url.trim(), deep }),
      });
      if (!r.ok) {
        const txt = await r.text();
        const msg = txt.includes("<") ? `Server error ${r.status}` : txt.slice(0, 120);
        setResult({ error: msg });
        setLoading(false);
        return;
      }
      const d = await r.json();
      setResult(d);
      // Push target + critical/high findings to expediente
      const domain = url.trim().replace(/^https?:\/\//, "").split("/")[0];
      addTarget({ value: domain, type: "domain", addedFrom: "payment-checker" });
      (d.findings || [])
        .filter(f => f.severity === "critical" || f.severity === "high")
        .forEach(f => addFinding({ ...f, target: domain, type: "payment" }));
    } catch (e) {
      setResult({ error: String(e) });
    }
    setLoading(false);
  }

  function sendToPitch() {
    if (!result) return;
    const ev = new CustomEvent("h4ck:pitch", {
      detail: {
        target: url,
        findings: result.findings || [],
        tech: (result.info?.techs || []).join(", "),
        risk_score: result.risk_score || 0,
      },
    });
    window.dispatchEvent(ev);
    window.dispatchEvent(new CustomEvent("h4ck:navigate", { detail: { page: "pitch" } }));
  }

  const realFindings = result?.findings?.filter(f => f.severity !== "info") || [];

  return (
    <div style={{ height: "100%", display: "flex", flexDirection: "column",
                  background: "#060810", color: "#c8ccd4",
                  fontFamily: "'IBM Plex Mono',monospace", overflow: "hidden" }}>

      {/* Tabs */}
      <div style={{ display: "flex", gap: 6, padding: "10px 20px",
                    borderBottom: "1px solid #0b0f1a" }}>
        <button style={Btn(tab === "audit")} onClick={() => setTab("audit")}>AUDITORÍA</button>
        <button style={Btn(tab === "cardgen")} onClick={() => setTab("cardgen")}>CARD GENERATOR</button>
      </div>

      <div style={{ flex: 1, overflow: "auto", padding: "16px 20px" }}>

        {/* ── AUDITORÍA ── */}
        {tab === "audit" && (
          <>
            <div style={{ display: "flex", gap: 10, marginBottom: 14, alignItems: "flex-end" }}>
              <div style={{ flex: 1 }}>
                <label style={L}>URL DEL CHECKOUT / TIENDA</label>
                <input value={url} onChange={e => setUrl(e.target.value)}
                       placeholder="https://tienda.com/checkout" style={S}
                       onKeyDown={e => e.key === "Enter" && runAudit()} />
              </div>
              <label style={{ display: "flex", alignItems: "center", gap: 6,
                              fontSize: 8, color: "#4a5568", cursor: "pointer",
                              paddingBottom: 2 }}>
                <input type="checkbox" checked={deep} onChange={e => setDeep(e.target.checked)} />
                DEEP SCAN
              </label>
              <button onClick={runAudit} disabled={loading || !url.trim()}
                      style={{ padding: "6px 18px", fontSize: 8, fontWeight: 700, letterSpacing: 1,
                               background: loading ? "#ff9f0a10" : "#ff9f0a20",
                               border: "1px solid #ff9f0a60", borderRadius: 5,
                               color: "#ff9f0a", cursor: loading || !url.trim() ? "not-allowed" : "pointer" }}>
                {loading ? "AUDITANDO..." : "AUDITAR"}
              </button>
            </div>

            {/* Info pills */}
            <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginBottom: 10,
                          fontSize: 7, color: "#4a5568" }}>
              {["Rate limiting", "Webhook spoofing", "Archivos expuestos",
                "Price tampering exposure", "Security headers", "Tech fingerprint"].map(t => (
                <span key={t} style={{ background: "#ff9f0a0a", border: "1px solid #ff9f0a20",
                                       borderRadius: 3, padding: "2px 6px", color: "#ff9f0a80" }}>{t}</span>
              ))}
            </div>

            {loading && (
              <div style={{ textAlign: "center", padding: "40px 0",
                            fontSize: 8, color: "#ff9f0a", letterSpacing: 1 }}>
                Analizando superficie de pago...
              </div>
            )}

            {result?.error && (
              <div style={{ background: "#ff2d5510", border: "1px solid #ff2d5530",
                            borderRadius: 6, padding: "10px 14px",
                            fontSize: 8, color: "#ff2d55" }}>{result.error}</div>
            )}

            {result && !result.error && (
              <>
                {/* Score + summary */}
                <div style={{ display: "flex", gap: 16, marginBottom: 14,
                              background: "#04060d", border: "1px solid #0f1520",
                              borderRadius: 8, padding: "14px 16px", alignItems: "center" }}>
                  <RiskGauge score={result.risk_score} />
                  <div style={{ flex: 1 }}>
                    <div style={{ fontSize: 9, color: "#c8ccd4", marginBottom: 8 }}>
                      {result.info?.final_url || url}
                    </div>
                    <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                      {result.summary?.critical > 0 && (
                        <span style={{ fontSize: 7, color: "#ff2d55",
                                       background: "#ff2d5514", border: "1px solid #ff2d5530",
                                       borderRadius: 3, padding: "2px 7px" }}>
                          {result.summary.critical} CRÍTICOS
                        </span>
                      )}
                      {result.summary?.high > 0 && (
                        <span style={{ fontSize: 7, color: "#ff9f0a",
                                       background: "#ff9f0a14", border: "1px solid #ff9f0a30",
                                       borderRadius: 3, padding: "2px 7px" }}>
                          {result.summary.high} ALTOS
                        </span>
                      )}
                      {result.summary?.medium > 0 && (
                        <span style={{ fontSize: 7, color: "#ffd60a",
                                       background: "#ffd60a14", border: "1px solid #ffd60a30",
                                       borderRadius: 3, padding: "2px 7px" }}>
                          {result.summary.medium} MEDIOS
                        </span>
                      )}
                      {result.info?.techs?.length > 0 && result.info.techs.map(t => (
                        <span key={t} style={{ fontSize: 7, color: "#0a84ff",
                                               background: "#0a84ff14", border: "1px solid #0a84ff30",
                                               borderRadius: 3, padding: "2px 7px" }}>{t}</span>
                      ))}
                    </div>
                  </div>
                  {realFindings.length > 0 && (
                    <button onClick={sendToPitch}
                            style={{ padding: "7px 14px", fontSize: 8, fontWeight: 700,
                                     letterSpacing: 1, background: "#bf5af220",
                                     border: "1px solid #bf5af260", borderRadius: 5,
                                     color: "#bf5af2", cursor: "pointer", flexShrink: 0 }}>
                      GENERAR PITCH
                    </button>
                  )}
                </div>

                {/* Findings */}
                <div style={{ fontSize: 7, color: "#4a5568", letterSpacing: 1, marginBottom: 8 }}>
                  HALLAZGOS — click para ver impacto
                </div>
                {result.findings.map((f, i) => <FindingRow key={i} f={f} />)}

                {realFindings.length === 0 && (
                  <div style={{ textAlign: "center", color: "#32d74b", fontSize: 8,
                                padding: "20px 0", letterSpacing: 1 }}>
                    Sin vulnerabilidades críticas detectadas en el escaneo pasivo
                  </div>
                )}
              </>
            )}
          </>
        )}

        {/* ── CARD GENERATOR ── */}
        {tab === "cardgen" && <CardGenPanel />}
      </div>
    </div>
  );
}
