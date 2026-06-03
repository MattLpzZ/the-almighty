import { useState, useEffect } from "react";
import ToolTerminal from "../components/ToolTerminal.jsx";
import { useWorkspace } from "../context/WorkspaceContext.jsx";

export default function XSSTester() {
  const [url,    setUrl]    = useState("");
  const [params, setParams] = useState("");
  const [method, setMethod] = useState("GET");
  const { pendingAction, setPendingAction, addFinding, activeTarget } = useWorkspace();

  useEffect(() => {
    if (pendingAction?.toolId === "xss") {
      const d = pendingAction.data;
      if (d?.value) setUrl(d.value);
      setPendingAction(null);
    }
  }, [pendingAction, setPendingAction]);

  useEffect(() => {
    if (activeTarget && !url) setUrl(activeTarget.startsWith("http") ? activeTarget : `http://${activeTarget}`);
  }, [activeTarget]);

  function onResult(lines) {
    lines.forEach(l => {
      if (l.text.includes("[VULN]") && l.text.includes("REFLECTED")) {
        const paramMatch = l.text.match(/param=(\w+)/);
        addFinding({ targetId: url, type: "xss", url, payload: l.text, severity: "high", detail: `XSS reflejado en param ${paramMatch?.[1] || "?"}` });
      }
    });
  }

  const S = { width: "100%", background: "#04060d", border: "1px solid #1a2540", borderRadius: 5, padding: "6px 8px", color: "#c8ccd4", fontSize: 9, fontFamily: "inherit" };
  const L = { fontSize: 8, color: "#4a5568", letterSpacing: 1, marginBottom: 4, display: "block" };

  return (
    <ToolTerminal
      toolId="xss"
      title="XSS TESTER"
      icon="⚡"
      color="#ff9f0a"
      endpoint="/api/tools/xss"
      buildBody={() => url.trim() ? { url: url.trim(), params: params.split(",").map(s => s.trim()).filter(Boolean), method } : null}
      onResult={onResult}
      docsUrl="https://owasp.org/www-community/attacks/xss/"
      renderControls={running => (
        <>
          <label style={L}>URL TARGET</label>
          <input value={url} onChange={e => setUrl(e.target.value)} placeholder="http://target.com/search?q=test" disabled={running} style={S} />
          <label style={{ ...L, marginTop: 8 }}>PARÁMETROS (coma-separados, vacío = auto-detect)</label>
          <input value={params} onChange={e => setParams(e.target.value)} placeholder="q,search,input" disabled={running} style={S} />
          <label style={{ ...L, marginTop: 8 }}>MÉTODO</label>
          <select value={method} onChange={e => setMethod(e.target.value)} disabled={running} style={S}>
            <option>GET</option>
            <option>POST</option>
          </select>
          <div style={{ fontSize: 7, color: "#2a3345", marginTop: 8 }}>
            XSS reflejado confirmado → Board automáticamente.
          </div>
        </>
      )}
    />
  );
}
