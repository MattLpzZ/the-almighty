import { useState, useEffect } from "react";
import ToolTerminal from "../components/ToolTerminal.jsx";
import { useWorkspace } from "../context/WorkspaceContext.jsx";

export default function SQLiTester() {
  const [url,   setUrl]   = useState("");
  const [data,  setData]  = useState("");
  const [level, setLevel] = useState(1);
  const [risk,  setRisk]  = useState(1);
  const { pendingAction, setPendingAction, addFinding, activeTarget } = useWorkspace();

  useEffect(() => {
    if (pendingAction?.toolId === "sqli") {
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
      if (l.text.toLowerCase().includes("is vulnerable") || l.text.includes("sqlmap identified")) {
        addFinding({ targetId: url, type: "sqli", url, detail: l.text.slice(0, 120), severity: "high" });
      }
    });
  }

  const S = { width: "100%", background: "#04060d", border: "1px solid #1a2540", borderRadius: 5, padding: "6px 8px", color: "#c8ccd4", fontSize: 9, fontFamily: "inherit" };
  const L = { fontSize: 8, color: "#4a5568", letterSpacing: 1, marginBottom: 4, display: "block" };

  return (
    <ToolTerminal
      toolId="sqli"
      title="SQLi TESTER"
      icon="💉"
      color="#bf5af2"
      endpoint="/api/tools/sqli"
      buildBody={() => url.trim() ? { url: url.trim(), data, level, risk } : null}
      onResult={onResult}
      docsUrl="https://sqlmap.org/"
      renderControls={running => (
        <>
          <label style={L}>URL TARGET</label>
          <input value={url} onChange={e => setUrl(e.target.value)} placeholder="http://target.com/page?id=1" disabled={running} style={S} />
          <label style={{ ...L, marginTop: 8 }}>DATA (POST body, opcional)</label>
          <input value={data} onChange={e => setData(e.target.value)} placeholder="user=admin&pass=test" disabled={running} style={S} />
          <div style={{ display: "flex", gap: 8, marginTop: 8 }}>
            <div style={{ flex: 1 }}>
              <label style={L}>LEVEL (1-5)</label>
              <input type="number" min={1} max={5} value={level} onChange={e => setLevel(+e.target.value)} disabled={running} style={S} />
            </div>
            <div style={{ flex: 1 }}>
              <label style={L}>RISK (1-3)</label>
              <input type="number" min={1} max={3} value={risk} onChange={e => setRisk(+e.target.value)} disabled={running} style={S} />
            </div>
          </div>
          <div style={{ fontSize: 7, color: "#2a3345", marginTop: 8 }}>
            SQLMap — inyecciones confirmadas se guardan en el Board.
          </div>
        </>
      )}
    />
  );
}
