import { useState, useEffect } from "react";
import ToolTerminal from "../components/ToolTerminal.jsx";
import { useWorkspace } from "../context/WorkspaceContext.jsx";

export default function SSRFChecker() {
  const [url, setUrl] = useState("");
  const { pendingAction, setPendingAction, addFinding, activeTarget } = useWorkspace();

  useEffect(() => {
    if (pendingAction?.toolId === "ssrf") {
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
      if (l.text.includes("[VULN]")) {
        const type = l.text.includes("CORS") ? "cors" : "ssrf";
        addFinding({ targetId: url, type, url, detail: l.text.slice(0, 120), severity: "high" });
      }
    });
  }

  const S = { width: "100%", background: "#04060d", border: "1px solid #1a2540", borderRadius: 5, padding: "6px 8px", color: "#c8ccd4", fontSize: 9, fontFamily: "inherit" };
  const L = { fontSize: 8, color: "#4a5568", letterSpacing: 1, marginBottom: 4, display: "block" };

  return (
    <ToolTerminal
      toolId="ssrf"
      title="SSRF / CORS"
      icon="🔁"
      color="#ff6b35"
      endpoint="/api/tools/ssrf"
      buildBody={() => url.trim() ? { url: url.trim() } : null}
      onResult={onResult}
      docsUrl="https://portswigger.net/web-security/ssrf"
      renderControls={running => (
        <>
          <label style={L}>URL TARGET</label>
          <input value={url} onChange={e => setUrl(e.target.value)} placeholder="http://target.com/redirect?url=" disabled={running} style={S} />
          <div style={{ fontSize: 7, color: "#2a3345", marginTop: 8, lineHeight: 1.5 }}>
            Prueba CORS misconfiguration (Origin: evil.com) y SSRF con URLs internas. Hallazgos → Board.
          </div>
        </>
      )}
    />
  );
}
