import { useState, useEffect } from "react";
import ToolTerminal from "../components/ToolTerminal.jsx";
import { useWorkspace } from "../context/WorkspaceContext.jsx";

export default function APIFuzzer() {
  const [baseUrl,  setBaseUrl]  = useState("");
  const [wordlist, setWordlist] = useState("/opt/wordlists/api-endpoints.txt");
  const [methods,  setMethods]  = useState(["GET"]);
  const { pendingAction, setPendingAction, addFinding, activeTarget } = useWorkspace();

  useEffect(() => {
    if (pendingAction?.toolId === "apifuzz") {
      const d = pendingAction.data;
      if (d?.value) setBaseUrl(d.value.startsWith("http") ? d.value : `http://${d.value}`);
      setPendingAction(null);
    }
  }, [pendingAction, setPendingAction]);

  useEffect(() => {
    if (activeTarget && !baseUrl) setBaseUrl(activeTarget.startsWith("http") ? activeTarget : `http://${activeTarget}`);
  }, [activeTarget]);

  function toggleMethod(m) {
    setMethods(prev => prev.includes(m) ? prev.filter(x => x !== m) : [...prev, m]);
  }

  function onResult(lines) {
    lines.forEach(l => {
      const m = l.text.match(/\[(FOUND|AUTH|ERR5xx|REDIR)\]\s+(\d+)\s+\w+\s+(https?:\/\/\S+)/);
      if (m) {
        const [, tag, status, url] = m;
        const severity = tag === "ERR5xx" ? "high" : tag === "FOUND" ? "medium" : "low";
        addFinding({ targetId: baseUrl, type: "api-endpoint", url, detail: `HTTP ${status}`, severity });
      }
    });
  }

  const S = { width: "100%", background: "#04060d", border: "1px solid #1a2540", borderRadius: 5, padding: "6px 8px", color: "#c8ccd4", fontSize: 9, fontFamily: "inherit" };
  const L = { fontSize: 8, color: "#4a5568", letterSpacing: 1, marginBottom: 4, display: "block" };

  return (
    <ToolTerminal
      toolId="apifuzz"
      title="API FUZZER"
      icon="🕸"
      color="#ff2d55"
      endpoint="/api/tools/apifuzz"
      buildBody={() => baseUrl.trim() && methods.length > 0 ? { base_url: baseUrl.trim(), wordlist, methods } : null}
      onResult={onResult}
      docsUrl="https://owasp.org/www-project-web-security-testing-guide/"
      renderControls={running => (
        <>
          <label style={L}>BASE URL</label>
          <input value={baseUrl} onChange={e => setBaseUrl(e.target.value)} placeholder="http://target.com" disabled={running} style={S} />
          <label style={{ ...L, marginTop: 8 }}>WORDLIST</label>
          <input value={wordlist} onChange={e => setWordlist(e.target.value)} disabled={running} style={S} />
          <label style={{ ...L, marginTop: 8 }}>MÉTODOS</label>
          {["GET", "POST", "PUT", "DELETE"].map(m => (
            <label key={m} style={{ display: "flex", alignItems: "center", gap: 6, marginBottom: 4, cursor: "pointer" }}>
              <input type="checkbox" checked={methods.includes(m)} onChange={() => toggleMethod(m)} disabled={running} />
              <span style={{ fontSize: 9, color: methods.includes(m) ? "#ff2d55" : "#8e8e93" }}>{m}</span>
            </label>
          ))}
          <div style={{ fontSize: 7, color: "#2a3345", marginTop: 8 }}>
            Endpoints 200/403/500 → Board automáticamente.
          </div>
        </>
      )}
    />
  );
}
