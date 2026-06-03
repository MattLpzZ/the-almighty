import { useState, useRef, useEffect } from "react";
import { useWorkspace } from "../context/WorkspaceContext.jsx";

const AI = "http://localhost:7860";

export default function ToolTerminal({
  toolId,
  title,
  icon,
  color,
  endpoint,
  buildBody,
  renderControls,
  onResult,
  docsUrl,
}) {
  const { addEvent, setToolActive } = useWorkspace();
  const [running, setRunning] = useState(false);
  const [lines,   setLines]   = useState([]);
  const [status,  setStatus]  = useState("");
  const abortRef  = useRef(null);
  const scrollRef = useRef(null);
  const linesRef  = useRef([]);

  useEffect(() => {
    if (scrollRef.current) scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
  }, [lines]);

  async function run() {
    const body = buildBody();
    if (!body) return;
    abortRef.current?.abort();
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    linesRef.current = [];
    setRunning(true);
    setLines([]);
    setStatus("Iniciando...");
    setToolActive(toolId, true);
    addEvent(title, `Iniciando en ${body.target || body.url || body.payload || ""}`, "info");

    try {
      const resp = await fetch(`${AI}${endpoint}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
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
          if (d.type === "output") {
            const entry = { text: d.line, t: "output" };
            linesRef.current = [...linesRef.current, entry];
            setLines(prev => [...prev, entry]);
          } else if (d.type === "done") {
            setStatus(`Completado (exit ${d.code})`);
            addEvent(title, "Completado", "info");
            if (onResult) onResult(linesRef.current);
          } else if (d.type === "error") {
            setStatus(`Error: ${d.msg}`);
            const entry = { text: `ERROR: ${d.msg}`, t: "error" };
            linesRef.current = [...linesRef.current, entry];
            setLines(prev => [...prev, entry]);
          }
        }
      }
    } catch (e) {
      if (e.name !== "AbortError") {
        setStatus("Error de conexión");
        setLines(prev => [...prev, { text: "Error de conexión con el servidor", t: "error" }]);
      } else {
        setStatus("Abortado");
      }
    } finally {
      setRunning(false);
      setToolActive(toolId, false);
      abortRef.current = null;
    }
  }

  function abort() {
    abortRef.current?.abort();
  }

  const lineColor = t => ({ error: "#ff2d55", warn: "#ffd60a", output: "#4a7560" }[t] || "#4a7560");

  return (
    <div style={{ display: "flex", flexDirection: "column", height: "100%",
                  background: "#060810", fontFamily: "'IBM Plex Mono',monospace" }}>

      <div style={{ height: 44, display: "flex", alignItems: "center", gap: 10,
                    padding: "0 16px", borderBottom: "1px solid #0e1424", flexShrink: 0 }}>
        <span style={{ fontSize: 16 }}>{icon}</span>
        <span style={{ fontFamily: "'Orbitron',monospace", fontSize: 11, fontWeight: 900,
                        color, letterSpacing: 3 }}>{title}</span>
        {docsUrl && (
          <a href={docsUrl} target="_blank" rel="noopener noreferrer"
            style={{ fontSize: 7, padding: "2px 8px", background: "#0a84ff10", border: "1px solid #0a84ff30", borderRadius: 3, color: "#0a84ff", cursor: "pointer", textDecoration: "none", letterSpacing: 0.5, fontFamily: "inherit" }}>
            📚 Docs
          </a>
        )}
        <div style={{ flex: 1 }} />
        {status && <span style={{ fontSize: 7, color: "#4a5568", letterSpacing: 1 }}>{status}</span>}
        {running && (
          <button onClick={abort}
                  style={{ background: "#ff2d5510", border: "1px solid #ff2d5540",
                           borderRadius: 5, color: "#ff2d55", fontSize: 9,
                           padding: "4px 12px", cursor: "pointer" }}>
            ⏹ ABORT
          </button>
        )}
      </div>

      <div style={{ flex: 1, display: "flex", overflow: "hidden" }}>

        <div style={{ width: 300, borderRight: "1px solid #0e1424", display: "flex",
                      flexDirection: "column", padding: 14, gap: 10, flexShrink: 0,
                      overflowY: "auto" }}>
          {renderControls(running)}
          <button onClick={running ? abort : run}
                  style={{
                    marginTop: "auto", padding: "10px",
                    background: running ? "#ff2d5518" : `linear-gradient(135deg,${color},${color}99)`,
                    border: `1px solid ${running ? "#ff2d5544" : color}`,
                    borderRadius: 7, color: running ? "#ff2d55" : "#fff",
                    fontSize: 10, fontWeight: 700, letterSpacing: 2,
                    cursor: "pointer", fontFamily: "'Orbitron',monospace",
                  }}>
            {running ? "⏹ ABORTAR" : "▶ EJECUTAR"}
          </button>
        </div>

        <div ref={scrollRef} style={{ flex: 1, overflowY: "auto", padding: "12px 16px",
                                       background: "#02040a" }}>
          {lines.length === 0 && !running && (
            <div style={{ display: "flex", alignItems: "center", justifyContent: "center",
                          height: "100%", opacity: 0.15, flexDirection: "column", gap: 8 }}>
              <div style={{ fontSize: 32, color }}>{icon}</div>
              <div style={{ fontSize: 8, color: "#4a5568", letterSpacing: 2 }}>TERMINAL — ESPERANDO</div>
            </div>
          )}
          {lines.map((l, i) => (
            <div key={i} style={{ fontSize: 9, color: lineColor(l.t), lineHeight: 1.6,
                                   fontFamily: "monospace", wordBreak: "break-all" }}>
              {l.text}
            </div>
          ))}
          {running && (
            <div style={{ fontSize: 9, color, animation: "fpulse 1s infinite" }}>▌</div>
          )}
        </div>
      </div>
    </div>
  );
}
