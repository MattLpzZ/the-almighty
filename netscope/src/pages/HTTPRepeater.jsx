import { useState, useEffect } from "react";
import { useWorkspace } from "../context/WorkspaceContext.jsx";

const AI = "http://localhost:7860";
const METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

export default function HTTPRepeater() {
  const [method,   setMethod]   = useState("GET");
  const [url,      setUrl]      = useState("");
  const [headers,  setHeaders]  = useState("Content-Type: application/json\nUser-Agent: H4CK-OS/1.0");
  const [body,     setBody]     = useState("");
  const [loading,  setLoading]  = useState(false);
  const [response, setResponse] = useState(null);
  const [history,  setHistory]  = useState(() => { try { return JSON.parse(localStorage.getItem("h4ck_repeater_hist") || "[]"); } catch { return []; } });
  const { pendingAction, setPendingAction, activeTarget } = useWorkspace();

  useEffect(() => {
    if (pendingAction?.toolId === "repeater") {
      const d = pendingAction.data;
      if (d?.value) setUrl(d.value);
      setPendingAction(null);
    }
  }, [pendingAction, setPendingAction]);

  useEffect(() => {
    if (activeTarget && !url) setUrl(activeTarget.startsWith("http") ? activeTarget : `http://${activeTarget}`);
  }, [activeTarget]);

  function parseHeaders(raw) {
    const obj = {};
    raw.split("\n").forEach(line => {
      const idx = line.indexOf(":");
      if (idx > 0) obj[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
    });
    return obj;
  }

  async function send() {
    if (!url.trim() || loading) return;
    setLoading(true);
    setResponse(null);
    try {
      const res = await fetch(`${AI}/api/tools/repeater`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ method, url: url.trim(), headers: parseHeaders(headers), body, follow_redirects: true }),
      });
      const data = await res.json();
      setResponse(data);
      const entry = { ts: Date.now(), method, url: url.trim(), status: data.status_code };
      const newHist = [entry, ...history].slice(0, 20);
      setHistory(newHist);
      localStorage.setItem("h4ck_repeater_hist", JSON.stringify(newHist));
    } catch (e) {
      setResponse({ error: e.message });
    } finally {
      setLoading(false);
    }
  }

  const statusColor = s => !s ? "#4a5568" : s < 300 ? "#32d74b" : s < 400 ? "#ffd60a" : s < 500 ? "#ff9f0a" : "#ff2d55";
  const S = { width: "100%", background: "#04060d", border: "1px solid #1a2540", borderRadius: 5, padding: "6px 8px", color: "#c8ccd4", fontSize: 9, fontFamily: "'IBM Plex Mono',monospace", resize: "vertical" };
  const L = { fontSize: 8, color: "#4a5568", letterSpacing: 1, marginBottom: 4, display: "block" };

  return (
    <div style={{ display: "flex", flexDirection: "column", height: "100%", background: "#060810", fontFamily: "'IBM Plex Mono',monospace" }}>
      <div style={{ height: 44, display: "flex", alignItems: "center", gap: 10, padding: "0 16px", borderBottom: "1px solid #0e1424", flexShrink: 0 }}>
        <span style={{ fontSize: 16 }}>↩</span>
        <span style={{ fontFamily: "'Orbitron',monospace", fontSize: 11, fontWeight: 900, color: "#ffd60a", letterSpacing: 3 }}>HTTP REPEATER</span>
        <a href="https://portswigger.net/burp/documentation/desktop/tools/repeater" target="_blank" rel="noopener noreferrer"
          style={{ fontSize: 7, padding: "2px 8px", background: "#0a84ff10", border: "1px solid #0a84ff30", borderRadius: 3, color: "#0a84ff", textDecoration: "none", letterSpacing: 0.5, fontFamily: "inherit" }}>
          📚 Docs
        </a>
      </div>

      <div style={{ flex: 1, display: "flex", overflow: "hidden" }}>
        <div style={{ width: 360, borderRight: "1px solid #0e1424", display: "flex", flexDirection: "column", padding: 14, gap: 8, flexShrink: 0, overflowY: "auto" }}>
          <div style={{ display: "flex", gap: 6 }}>
            <select value={method} onChange={e => setMethod(e.target.value)} style={{ ...S, width: 90 }}>
              {METHODS.map(m => <option key={m}>{m}</option>)}
            </select>
            <input value={url} onChange={e => setUrl(e.target.value)} placeholder="https://target.com/api/endpoint"
              style={{ ...S, flex: 1 }} onKeyDown={e => e.key === "Enter" && send()} />
          </div>
          <label style={L}>HEADERS</label>
          <textarea value={headers} onChange={e => setHeaders(e.target.value)} rows={4} style={S} />
          <label style={L}>BODY</label>
          <textarea value={body} onChange={e => setBody(e.target.value)} rows={6} placeholder='{"key":"value"}' style={S} />
          <button onClick={send} disabled={loading}
            style={{ padding: "10px", background: loading ? "#1a2540" : "linear-gradient(135deg,#ffd60a,#ffd60a99)", border: "1px solid #ffd60a", borderRadius: 7, color: loading ? "#4a5568" : "#060810", fontSize: 10, fontWeight: 700, letterSpacing: 2, cursor: loading ? "not-allowed" : "pointer", fontFamily: "'Orbitron',monospace" }}>
            {loading ? "ENVIANDO..." : "▶ SEND"}
          </button>
          {history.length > 0 && (
            <>
              <span style={{ ...L, marginTop: 8 }}>HISTORIAL</span>
              {history.map((h, i) => (
                <button key={i} onClick={() => setUrl(h.url)}
                  style={{ padding: "4px 6px", background: "transparent", border: "1px solid #1a2540", borderRadius: 4, color: "#8e8e93", fontSize: 8, textAlign: "left", cursor: "pointer", fontFamily: "inherit" }}>
                  <span style={{ color: statusColor(h.status) }}>{h.status}</span> {h.method} {h.url.slice(0, 35)}
                </button>
              ))}
            </>
          )}
        </div>

        <div style={{ flex: 1, display: "flex", flexDirection: "column", padding: 14, gap: 8, overflow: "hidden" }}>
          {!response && !loading && (
            <div style={{ flex: 1, display: "flex", alignItems: "center", justifyContent: "center", opacity: 0.15, flexDirection: "column", gap: 8 }}>
              <div style={{ fontSize: 32, color: "#ffd60a" }}>↩</div>
              <div style={{ fontSize: 8, color: "#4a5568", letterSpacing: 2 }}>ESPERANDO REQUEST</div>
            </div>
          )}
          {response && !response.error && (
            <>
              <div style={{ display: "flex", gap: 8, alignItems: "center", flexShrink: 0 }}>
                <span style={{ fontSize: 16, fontWeight: 900, color: statusColor(response.status_code) }}>{response.status_code}</span>
                <span style={{ fontSize: 8, color: "#4a5568" }}>{response.time_ms}ms</span>
                <span style={{ fontSize: 8, color: "#4a5568", flex: 1, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{response.url}</span>
              </div>
              <div style={{ overflowY: "auto", flex: 1 }}>
                <div style={{ fontSize: 8, color: "#4a5568", letterSpacing: 1, marginBottom: 6 }}>HEADERS</div>
                {Object.entries(response.headers || {}).map(([k, v]) => (
                  <div key={k} style={{ fontSize: 8, color: "#6a7585", marginBottom: 2 }}>
                    <span style={{ color: "#0a84ff" }}>{k}</span>: {v}
                  </div>
                ))}
                <div style={{ fontSize: 8, color: "#4a5568", letterSpacing: 1, marginTop: 12, marginBottom: 6 }}>BODY</div>
                <pre style={{ fontSize: 8, color: "#c8ccd4", lineHeight: 1.6, whiteSpace: "pre-wrap", wordBreak: "break-all", background: "#02040a", padding: 10, borderRadius: 4 }}>
                  {response.body}
                </pre>
              </div>
            </>
          )}
          {response?.error && (
            <div style={{ color: "#ff2d55", fontSize: 9 }}>[ERR] {response.error}</div>
          )}
        </div>
      </div>
    </div>
  );
}
