import { useState, useEffect } from "react";
import ToolTerminal from "../components/ToolTerminal.jsx";
import { useWorkspace } from "../context/WorkspaceContext.jsx";

export default function VulnScanner() {
  const [target, setTarget] = useState("");
  const [port,   setPort]   = useState("80");
  const { pendingAction, setPendingAction, addFinding, addCve, activeTarget } = useWorkspace();

  useEffect(() => {
    if (pendingAction?.toolId === "vulnscan") {
      const d = pendingAction.data;
      if (d?.value) setTarget(d.value);
      setPendingAction(null);
    }
  }, [pendingAction, setPendingAction]);

  useEffect(() => {
    if (activeTarget && !target) setTarget(activeTarget);
  }, [activeTarget]);

  function onResult(lines) {
    const cveRe = /CVE-\d{4}-\d+/g;
    const found = new Set();
    lines.forEach(l => { const m = l.text.match(cveRe); if (m) m.forEach(c => found.add(c)); });
    found.forEach(cveId => addCve({ targetId: target.trim(), cveId, cvss: null, description: "", msfModule: "" }));
    lines.forEach(l => {
      if (l.text.includes("OSVDB") || l.text.includes("+ /")) {
        addFinding({ targetId: target.trim(), type: "web-vuln", url: `http://${target.trim()}`, detail: l.text.slice(0, 120), severity: "medium" });
      }
    });
  }

  const S = { width: "100%", background: "#04060d", border: "1px solid #1a2540", borderRadius: 5, padding: "6px 8px", color: "#c8ccd4", fontSize: 9, fontFamily: "inherit" };
  const L = { fontSize: 8, color: "#4a5568", letterSpacing: 1, marginBottom: 4, display: "block" };

  return (
    <ToolTerminal
      toolId="vulnscan"
      title="VULN SCANNER"
      icon="🔬"
      color="#ff9f0a"
      endpoint="/api/tools/vulnscan"
      buildBody={() => target.trim() ? { target: target.trim(), port } : null}
      onResult={onResult}
      docsUrl="https://github.com/sullo/nikto/wiki"
      renderControls={running => (
        <>
          <label style={L}>TARGET (IP o dominio)</label>
          <input value={target} onChange={e => setTarget(e.target.value)} placeholder="192.168.1.50" disabled={running} style={S} />
          <label style={{ ...L, marginTop: 8 }}>PUERTO</label>
          <input value={port} onChange={e => setPort(e.target.value)} placeholder="80" disabled={running} style={S} />
          <div style={{ fontSize: 7, color: "#2a3345", marginTop: 8, lineHeight: 1.5 }}>
            Nikto — detecta config insegura, CVEs, headers faltantes, archivos expuestos.
          </div>
        </>
      )}
    />
  );
}
