import { useState, useEffect, useRef } from "react";

const AI = "http://localhost:7860";

export default function PitchGenerator({ onBack }) {
  const [target,    setTarget]    = useState("");
  const [tech,      setTech]      = useState("");
  const [riskScore, setRiskScore] = useState(50);
  const [findings,  setFindings]  = useState([{ severity: "high", detail: "", impact: "" }]);
  const [output,    setOutput]    = useState("");
  const [loading,   setLoading]   = useState(false);
  const [savedPath, setSavedPath] = useState("");
  const [copied,    setCopied]    = useState(false);
  const abortRef  = useRef(null);
  const outputRef = useRef(null);

  // Listen for data from PaymentChecker
  useEffect(() => {
    function onPitch(e) {
      const d = e.detail;
      if (d.target)    setTarget(d.target);
      if (d.tech)      setTech(d.tech);
      if (d.risk_score !== undefined) setRiskScore(d.risk_score);
      if (d.findings?.length) {
        const real = d.findings.filter(f => f.severity !== "info" && f.detail);
        if (real.length) setFindings(real);
      }
    }
    window.addEventListener("h4ck:pitch", onPitch);
    return () => window.removeEventListener("h4ck:pitch", onPitch);
  }, []);

  useEffect(() => {
    if (outputRef.current) outputRef.current.scrollTop = outputRef.current.scrollHeight;
  }, [output]);

  const S = { width: "100%", background: "#04060d", border: "1px solid #1a2540",
              borderRadius: 5, padding: "6px 8px", color: "#c8ccd4",
              fontSize: 9, fontFamily: "inherit" };
  const L = { fontSize: 8, color: "#4a5568", letterSpacing: 1, marginBottom: 4, display: "block" };

  function addFinding() {
    setFindings(prev => [...prev, { severity: "medium", detail: "", impact: "" }]);
  }

  function removeFinding(i) {
    setFindings(prev => prev.filter((_, idx) => idx !== i));
  }

  function updateFinding(i, key, val) {
    setFindings(prev => prev.map((f, idx) => idx === i ? { ...f, [key]: val } : f));
  }

  async function generate() {
    if (!target.trim()) return;
    abortRef.current?.abort();
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setLoading(true);
    setOutput("");
    setSavedPath("");

    try {
      const resp = await fetch(`${AI}/api/pitch/generate`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target: target.trim(),
          findings: findings.filter(f => f.detail.trim()),
          tech: tech.trim(),
          risk_score: riskScore,
        }),
        signal: ctrl.signal,
      });

      const reader  = resp.body.getReader();
      const decoder = new TextDecoder();
      let buf = "";

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        const parts = buf.split("\n");
        buf = parts.pop();
        for (const part of parts) {
          if (!part.startsWith("data: ")) continue;
          let d; try { d = JSON.parse(part.slice(6)); } catch { continue; }
          if (d.type === "token") setOutput(prev => prev + d.t);
          if (d.type === "saved") setSavedPath(d.path || "");
          if (d.type === "done")  setLoading(false);
        }
      }
    } catch (e) {
      if (e.name !== "AbortError") setOutput(`Error: ${e.message}`);
    }
    setLoading(false);
  }

  function copyOutput() {
    navigator.clipboard.writeText(output);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  }

  async function exportTxt() {
    try {
      const r = await fetch(`${AI}/api/report/export`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ content: output, format: "txt", title: `Pitch ${target}` }),
      });
      const blob = await r.blob();
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = `pitch-${target.replace(/[^a-z0-9]/gi, "_")}.txt`;
      a.click();
    } catch { }
  }

  async function exportDocx() {
    try {
      const r = await fetch(`${AI}/api/report/export`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ content: output, format: "docx", title: `Pitch ${target}` }),
      });
      const blob = await r.blob();
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = `pitch-${target.replace(/[^a-z0-9]/gi, "_")}.docx`;
      a.click();
    } catch { }
  }

  const riskColor = riskScore < 40 ? "#ff2d55" : riskScore < 60 ? "#ff9f0a" : riskScore < 80 ? "#ffd60a" : "#32d74b";

  return (
    <div style={{ height: "100%", display: "flex", flexDirection: "column",
                  background: "#060810", color: "#c8ccd4",
                  fontFamily: "'IBM Plex Mono',monospace", overflow: "hidden" }}>

      {/* Header */}
      <div style={{ padding: "14px 20px 10px", borderBottom: "1px solid #0b0f1a",
                    display: "flex", alignItems: "center", gap: 12 }}>
        <div style={{ width: 28, height: 28, borderRadius: 7,
                      background: "linear-gradient(135deg,#bf5af222,#0a84ff0a)",
                      border: "1px solid #bf5af235",
                      display: "flex", alignItems: "center", justifyContent: "center",
                      fontSize: 14, color: "#bf5af2" }}>◑</div>
        <div>
          <div style={{ fontFamily: "'Orbitron'", fontSize: 12, fontWeight: 900,
                        color: "#e5e5e7", letterSpacing: 2 }}>
            PITCH <span style={{ color: "#bf5af2" }}>GENERATOR</span>
          </div>
          <div style={{ fontSize: 7, color: "#2a3345", letterSpacing: 1 }}>
            HALLAZGOS → PROPUESTA PROFESIONAL → CLIENTE
          </div>
        </div>
      </div>

      <div style={{ flex: 1, display: "flex", overflow: "hidden" }}>

        {/* LEFT — inputs */}
        <div style={{ width: 320, flexShrink: 0, borderRight: "1px solid #0b0f1a",
                      overflow: "auto", padding: "16px" }}>

          <label style={L}>EMPRESA / DOMINIO TARGET</label>
          <input value={target} onChange={e => setTarget(e.target.value)}
                 placeholder="tienda-cliente.com" style={{ ...S, marginBottom: 10 }} />

          <label style={L}>TECNOLOGÍA DETECTADA</label>
          <input value={tech} onChange={e => setTech(e.target.value)}
                 placeholder="WooCommerce, Shopify..." style={{ ...S, marginBottom: 10 }} />

          <label style={L}>RISK SCORE: <span style={{ color: riskColor }}>{riskScore}/100</span></label>
          <input type="range" min={0} max={100} value={riskScore}
                 onChange={e => setRiskScore(+e.target.value)}
                 style={{ width: "100%", marginBottom: 14, accentColor: riskColor }} />

          <div style={{ display: "flex", justifyContent: "space-between",
                        alignItems: "center", marginBottom: 8 }}>
            <label style={{ ...L, margin: 0 }}>HALLAZGOS</label>
            <button onClick={addFinding}
                    style={{ fontSize: 7, padding: "2px 8px", background: "#bf5af214",
                             border: "1px solid #bf5af230", borderRadius: 3,
                             color: "#bf5af2", cursor: "pointer" }}>+ AÑADIR</button>
          </div>

          {findings.map((f, i) => (
            <div key={i} style={{ background: "#04060d", border: "1px solid #0f1520",
                                   borderRadius: 6, padding: "10px", marginBottom: 8 }}>
              <div style={{ display: "flex", justifyContent: "space-between",
                            alignItems: "center", marginBottom: 6 }}>
                <select value={f.severity} onChange={e => updateFinding(i, "severity", e.target.value)}
                        style={{ ...S, width: "auto", padding: "3px 6px" }}>
                  <option value="critical">CRÍTICO</option>
                  <option value="high">ALTO</option>
                  <option value="medium">MEDIO</option>
                  <option value="low">BAJO</option>
                </select>
                {findings.length > 1 && (
                  <button onClick={() => removeFinding(i)}
                          style={{ fontSize: 7, padding: "2px 6px", background: "#ff2d5510",
                                   border: "1px solid #ff2d5530", borderRadius: 3,
                                   color: "#ff2d55", cursor: "pointer" }}>✕</button>
                )}
              </div>
              <input value={f.detail} onChange={e => updateFinding(i, "detail", e.target.value)}
                     placeholder="Hallazgo técnico..." style={{ ...S, marginBottom: 6, fontSize: 8 }} />
              <input value={f.impact} onChange={e => updateFinding(i, "impact", e.target.value)}
                     placeholder="Impacto en el negocio..." style={{ ...S, fontSize: 8 }} />
            </div>
          ))}

          <button onClick={generate} disabled={loading || !target.trim()}
                  style={{ width: "100%", padding: "9px", fontSize: 9, fontWeight: 700,
                           letterSpacing: 1, background: loading ? "#bf5af210" : "#bf5af220",
                           border: "1px solid #bf5af260", borderRadius: 6,
                           color: "#bf5af2", cursor: loading || !target.trim() ? "not-allowed" : "pointer",
                           marginTop: 6 }}>
            {loading ? "GENERANDO..." : "GENERAR PROPUESTA"}
          </button>
        </div>

        {/* RIGHT — output */}
        <div style={{ flex: 1, display: "flex", flexDirection: "column", overflow: "hidden" }}>
          {/* Toolbar */}
          {output && (
            <div style={{ padding: "8px 14px", borderBottom: "1px solid #0b0f1a",
                          display: "flex", gap: 8, alignItems: "center" }}>
              <span style={{ fontSize: 7, color: "#4a5568", flex: 1 }}>
                {savedPath && `Guardado: ${savedPath}`}
              </span>
              <button onClick={copyOutput}
                      style={{ fontSize: 7, padding: "3px 10px",
                               background: copied ? "#32d74b14" : "#0a84ff14",
                               border: `1px solid ${copied ? "#32d74b30" : "#0a84ff30"}`,
                               borderRadius: 4, color: copied ? "#32d74b" : "#0a84ff", cursor: "pointer" }}>
                {copied ? "COPIADO" : "COPIAR"}
              </button>
              <button onClick={exportTxt}
                      style={{ fontSize: 7, padding: "3px 10px", background: "#4a556814",
                               border: "1px solid #4a556830", borderRadius: 4,
                               color: "#8e8e93", cursor: "pointer" }}>TXT</button>
              <button onClick={exportDocx}
                      style={{ fontSize: 7, padding: "3px 10px", background: "#bf5af214",
                               border: "1px solid #bf5af230", borderRadius: 4,
                               color: "#bf5af2", cursor: "pointer" }}>WORD</button>
            </div>
          )}

          <div ref={outputRef} style={{ flex: 1, overflow: "auto", padding: "20px 24px" }}>
            {!output && !loading && (
              <div style={{ textAlign: "center", color: "#2a3345",
                            fontSize: 8, padding: "60px 0", letterSpacing: 1, lineHeight: 2 }}>
                Completa los hallazgos a la izquierda<br />
                y presiona GENERAR PROPUESTA<br /><br />
                <span style={{ color: "#1a2235" }}>
                  O ve a Payment Checker → audita un sitio → click GENERAR PITCH
                </span>
              </div>
            )}

            {loading && !output && (
              <div style={{ textAlign: "center", color: "#bf5af2",
                            fontSize: 8, padding: "60px 0", letterSpacing: 1 }}>
                Redactando propuesta...
              </div>
            )}

            {output && (
              <div style={{ fontSize: 9, lineHeight: 1.9, color: "#c8ccd4",
                            whiteSpace: "pre-wrap", wordBreak: "break-word" }}>
                {output.split("\n").map((line, i) => {
                  if (line.startsWith("# "))
                    return <div key={i} style={{ fontSize: 14, fontWeight: 900, color: "#e5e5e7",
                                                  fontFamily: "'Orbitron'", letterSpacing: 2,
                                                  marginBottom: 12, marginTop: i > 0 ? 20 : 0 }}>
                      {line.slice(2)}
                    </div>;
                  if (line.startsWith("## "))
                    return <div key={i} style={{ fontSize: 10, fontWeight: 700, color: "#bf5af2",
                                                  letterSpacing: 1.5, marginTop: 16, marginBottom: 6 }}>
                      {line.slice(3)}
                    </div>;
                  if (line.startsWith("### "))
                    return <div key={i} style={{ fontSize: 9, fontWeight: 700, color: "#0a84ff",
                                                  letterSpacing: 1, marginTop: 10, marginBottom: 4 }}>
                      {line.slice(4)}
                    </div>;
                  if (line.startsWith("- ") || line.startsWith("* "))
                    return <div key={i} style={{ paddingLeft: 14, color: "#8e8e93" }}>
                      <span style={{ color: "#bf5af2", marginRight: 6 }}>▸</span>{line.slice(2)}
                    </div>;
                  if (line.startsWith("---"))
                    return <hr key={i} style={{ border: "none", borderTop: "1px solid #0b0f1a",
                                                margin: "14px 0" }} />;
                  if (line.startsWith("*") && line.endsWith("*"))
                    return <div key={i} style={{ color: "#4a5568", fontStyle: "italic" }}>{line.slice(1, -1)}</div>;
                  return <div key={i}>{line || " "}</div>;
                })}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
