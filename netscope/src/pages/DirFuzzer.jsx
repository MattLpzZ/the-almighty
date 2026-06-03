import { useState, useEffect } from "react";
import ToolTerminal from "../components/ToolTerminal.jsx";
import { useWorkspace } from "../context/WorkspaceContext.jsx";

export default function DirFuzzer() {
  const [url, setUrl]   = useState("");
  const [ext, setExt]   = useState("");
  const { pendingAction, setPendingAction, addFinding, activeTarget } = useWorkspace();

  useEffect(() => {
    if (pendingAction?.toolId === "dirfuzzer") {
      const d = pendingAction.data;
      if (d?.value) setUrl(d.value.startsWith("http") ? d.value : `http://${d.value}`);
      setPendingAction(null);
    }
  }, [pendingAction, setPendingAction]);

  useEffect(() => {
    if (activeTarget && !url) setUrl(activeTarget.startsWith("http") ? activeTarget : `http://${activeTarget}`);
  }, [activeTarget]);

  function onResult(lines) {
    lines.forEach(l => {
      const m = l.text.match(/(?:Found|\/\S+)\s+\(Status:\s*(\d+)\)/);
      const path = l.text.match(/\/([\w./%-]+)/)?.[0];
      if (m && path) {
        const status = parseInt(m[1]);
        if ([200, 403, 301, 302].includes(status)) {
          addFinding({ targetId: url, type: "api-endpoint", url: `${url.replace(/\/$/, "")}${path}`, detail: `Status: ${status}`, severity: status === 200 ? "medium" : "low" });
        }
      }
    });
  }

  const S = { width: "100%", background: "#04060d", border: "1px solid #1a2540", borderRadius: 5, padding: "6px 8px", color: "#c8ccd4", fontSize: 9, fontFamily: "inherit" };
  const L = { fontSize: 8, color: "#4a5568", letterSpacing: 1, marginBottom: 4, display: "block" };

  return (
    <ToolTerminal
      toolId="dirfuzzer"
      title="DIR FUZZER"
      icon="📂"
      color="#0a84ff"
      endpoint="/api/tools/dirfuzz"
      buildBody={() => url.trim() ? { url: url.trim(), ext: ext.trim() } : null}
      onResult={onResult}
      docsUrl="https://github.com/OJ/gobuster"
      renderControls={running => (
        <>
          <label style={L}>URL BASE</label>
          <input value={url} onChange={e => setUrl(e.target.value)} placeholder="http://target.com" disabled={running} style={S} />
          <label style={{ ...L, marginTop: 8 }}>EXTENSIONES (opcional)</label>
          <input value={ext} onChange={e => setExt(e.target.value)} placeholder="php,html,txt" disabled={running} style={S} />
          <div style={{ fontSize: 7, color: "#2a3345", marginTop: 8, lineHeight: 1.5 }}>
            Gobuster — fuerza bruta de rutas y archivos. Rutas encontradas van al Board automáticamente.
          </div>
        </>
      )}
    />
  );
}
