import { useState, useEffect, useRef } from "react";
import { useWorkspace } from "../context/WorkspaceContext.jsx";

const AI = "http://localhost:7860";

export default function MSFConsole() {
  const [input,    setInput]    = useState("");
  const [lines,    setLines]    = useState(["[*] H4CK-OS — Metasploit RPC Console", "[*] Escribe un comando MSF o usa los botones rápidos."]);
  const [loading,  setLoading]  = useState(false);
  const [status,   setStatus]   = useState("checking");
  const [sessions, setSessions] = useState({});
  const [tab,      setTab]      = useState("console");
  const [modQ,     setModQ]     = useState("");
  const [modules,  setModules]  = useState([]);
  const scrollRef  = useRef(null);
  const inputRef   = useRef(null);
  const historyRef = useRef([]);
  const histIdxRef = useRef(-1);
  const { pendingAction, setPendingAction, addSession, addEvent } = useWorkspace();

  // Auto-scroll
  useEffect(() => {
    if (scrollRef.current) scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
  }, [lines]);

  // Check MSF status
  useEffect(() => {
    checkStatus();
    const t = setInterval(checkStatus, 15000);
    return () => clearInterval(t);
  }, []);

  // Load sessions when tab changes
  useEffect(() => {
    if (tab === "sessions") loadSessions();
  }, [tab]);

  // Handle pendingAction (launched from board with a CVE or target)
  useEffect(() => {
    if (pendingAction?.toolId === "msf") {
      const d = pendingAction.data;
      if (d?.value) {
        const cmd = d.cveId && d.msfModule
          ? `use ${d.msfModule}\nset RHOSTS ${d.value}\nrun`
          : `use auxiliary/scanner/portscan/tcp\nset RHOSTS ${d.value}\nrun`;
        setInput(cmd.split("\n")[0]);
        setLines(prev => [...prev, `[→] Target pre-llenado: ${d.value}${d.cveId ? ` / ${d.cveId}` : ""}`]);
      }
      setPendingAction(null);
    }
  }, [pendingAction, setPendingAction]);

  async function checkStatus() {
    try {
      const r = await fetch(`${AI}/api/msf-status`);
      const d = await r.json();
      setStatus(d.connected ? "online" : "offline");
    } catch {
      setStatus("offline");
    }
  }

  async function loadSessions() {
    try {
      const r = await fetch(`${AI}/api/msf/sessions`);
      const d = await r.json();
      setSessions(d.sessions || {});
    } catch {}
  }

  async function searchModules() {
    if (!modQ.trim()) return;
    try {
      const r = await fetch(`${AI}/api/msf/modules?q=${encodeURIComponent(modQ)}`);
      const d = await r.json();
      setModules(d.modules || []);
    } catch {}
  }

  async function send(cmd) {
    const command = (cmd || input).trim();
    if (!command || loading) return;
    historyRef.current = [command, ...historyRef.current.slice(0, 49)];
    histIdxRef.current = -1;
    setLines(prev => [...prev, `msf6 > ${command}`]);
    setInput("");
    setLoading(true);
    try {
      const r = await fetch(`${AI}/api/msf/exec`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ command }),
      });
      const d = await r.json();
      if (d.output) {
        d.output.split("\n").filter(Boolean).forEach(l => setLines(prev => [...prev, l]));
      }
      addEvent("MSF", command.slice(0, 50), "info");
      // detect new sessions
      if (command.includes("run") || command.includes("exploit")) {
        loadSessions();
      }
    } catch (e) {
      setLines(prev => [...prev, `[ERR] ${e.message}`]);
    } finally {
      setLoading(false);
      inputRef.current?.focus();
    }
  }

  function handleKey(e) {
    if (e.key === "Enter") { send(); return; }
    if (e.key === "ArrowUp") {
      e.preventDefault();
      const next = Math.min(histIdxRef.current + 1, historyRef.current.length - 1);
      histIdxRef.current = next;
      setInput(historyRef.current[next] || "");
    }
    if (e.key === "ArrowDown") {
      e.preventDefault();
      const next = Math.max(histIdxRef.current - 1, -1);
      histIdxRef.current = next;
      setInput(next === -1 ? "" : historyRef.current[next] || "");
    }
  }

  const QUICK = [
    { label: "db_status",    cmd: "db_status" },
    { label: "sessions -l",  cmd: "sessions -l" },
    { label: "version",      cmd: "version" },
    { label: "help",         cmd: "help" },
  ];

  const statusColor = { online: "#32d74b", offline: "#ff2d55", checking: "#ffd60a" }[status];
  const S = { width: "100%", background: "#04060d", border: "1px solid #1a2540", borderRadius: 5, padding: "6px 8px", color: "#c8ccd4", fontSize: 9, fontFamily: "'IBM Plex Mono',monospace" };

  return (
    <div style={{ display: "flex", flexDirection: "column", height: "100%", background: "#060810", fontFamily: "'IBM Plex Mono',monospace" }}>
      {/* Header */}
      <div style={{ height: 44, display: "flex", alignItems: "center", gap: 10, padding: "0 16px", borderBottom: "1px solid #0e1424", flexShrink: 0 }}>
        <span style={{ fontSize: 16 }}>💥</span>
        <span style={{ fontFamily: "'Orbitron',monospace", fontSize: 11, fontWeight: 900, color: "#ff2d55", letterSpacing: 3 }}>MSF CONSOLE</span>
        <div style={{ display: "flex", alignItems: "center", gap: 5, marginLeft: 8 }}>
          <span style={{ width: 6, height: 6, borderRadius: "50%", background: statusColor, boxShadow: status === "online" ? `0 0 6px ${statusColor}` : "none" }} />
          <span style={{ fontSize: 7, color: statusColor, letterSpacing: 1 }}>MSF {status.toUpperCase()}</span>
        </div>
        <a href="https://docs.metasploit.com/" target="_blank" rel="noopener noreferrer"
          style={{ fontSize: 7, padding: "2px 8px", background: "#0a84ff10", border: "1px solid #0a84ff30", borderRadius: 3, color: "#0a84ff", textDecoration: "none", letterSpacing: 0.5, fontFamily: "inherit" }}>
          📚 Docs
        </a>
        <div style={{ flex: 1 }} />
        {QUICK.map(q => (
          <button key={q.label} onClick={() => send(q.cmd)}
            style={{ fontSize: 7, padding: "3px 8px", background: "#ff2d5510", border: "1px solid #ff2d5530", borderRadius: 3, color: "#ff2d5580", cursor: "pointer", fontFamily: "inherit" }}>
            {q.label}
          </button>
        ))}
      </div>

      {/* Tabs */}
      <div style={{ display: "flex", borderBottom: "1px solid #0e1424", flexShrink: 0 }}>
        {["console", "sessions", "modules"].map(t => (
          <button key={t} onClick={() => setTab(t)}
            style={{ padding: "6px 16px", background: "transparent", border: "none", borderBottom: tab === t ? "2px solid #ff2d55" : "2px solid transparent", color: tab === t ? "#ff2d55" : "#4a5568", fontSize: 9, cursor: "pointer", fontFamily: "inherit", letterSpacing: 1 }}>
            {t.toUpperCase()}
          </button>
        ))}
      </div>

      {/* Console tab */}
      {tab === "console" && (
        <div style={{ flex: 1, display: "flex", flexDirection: "column", overflow: "hidden" }}>
          <div ref={scrollRef} style={{ flex: 1, overflowY: "auto", padding: "10px 14px", background: "#02040a" }}>
            {lines.map((l, i) => (
              <div key={i} style={{ fontSize: 9, color: l.startsWith("msf6") ? "#ff2d55" : l.startsWith("[*]") ? "#0a84ff" : l.startsWith("[+]") ? "#32d74b" : l.startsWith("[ERR]") ? "#ff2d55" : l.startsWith("[→]") ? "#ffd60a" : "#c8ccd4", lineHeight: 1.7, fontFamily: "monospace" }}>
                {l}
              </div>
            ))}
            {loading && <div style={{ fontSize: 9, color: "#ff2d55", animation: "fpulse 1s infinite" }}>▌</div>}
          </div>
          <div style={{ display: "flex", gap: 6, padding: "8px 14px", borderTop: "1px solid #0e1424", flexShrink: 0 }}>
            <span style={{ fontSize: 9, color: "#ff2d55", alignSelf: "center", whiteSpace: "nowrap" }}>msf6 &gt;</span>
            <input ref={inputRef} value={input} onChange={e => setInput(e.target.value)}
              onKeyDown={handleKey} disabled={loading}
              placeholder="use exploit/multi/handler ..."
              style={{ ...S, flex: 1 }} autoFocus />
            <button onClick={() => send()} disabled={loading}
              style={{ padding: "6px 14px", background: loading ? "#1a2540" : "#ff2d5520", border: "1px solid #ff2d5540", borderRadius: 5, color: "#ff2d55", fontSize: 9, cursor: loading ? "not-allowed" : "pointer", fontFamily: "inherit" }}>
              {loading ? "..." : "SEND"}
            </button>
          </div>
        </div>
      )}

      {/* Sessions tab */}
      {tab === "sessions" && (
        <div style={{ flex: 1, overflowY: "auto", padding: 14 }}>
          <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 10 }}>
            <span style={{ fontSize: 8, color: "#4a5568", letterSpacing: 1 }}>SESIONES ACTIVAS</span>
            <button onClick={loadSessions} style={{ fontSize: 7, padding: "2px 8px", background: "#ff2d5510", border: "1px solid #ff2d5530", borderRadius: 3, color: "#ff2d5580", cursor: "pointer" }}>↻ REFRESH</button>
          </div>
          {Object.keys(sessions).length === 0
            ? <div style={{ color: "#2a3345", fontSize: 9, textAlign: "center", marginTop: 40 }}>Sin sesiones activas</div>
            : Object.entries(sessions).map(([id, s]) => (
              <div key={id} style={{ padding: "8px 10px", background: "#04060d", border: "1px solid #ff2d5520", borderRadius: 5, marginBottom: 6 }}>
                <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                  <span style={{ fontSize: 9, color: "#ff2d55", fontWeight: 700 }}>#{id}</span>
                  <span style={{ fontSize: 8, color: "#c8ccd4" }}>{s.type || "shell"}</span>
                  <span style={{ fontSize: 8, color: "#4a5568" }}>{s.info || ""}</span>
                  <span style={{ marginLeft: "auto", fontSize: 8, color: "#32d74b" }}>{s.tunnel_peer || ""}</span>
                </div>
              </div>
            ))
          }
        </div>
      )}

      {/* Modules tab */}
      {tab === "modules" && (
        <div style={{ flex: 1, display: "flex", flexDirection: "column", overflow: "hidden", padding: 14 }}>
          <div style={{ display: "flex", gap: 6, marginBottom: 10 }}>
            <input value={modQ} onChange={e => setModQ(e.target.value)}
              onKeyDown={e => e.key === "Enter" && searchModules()}
              placeholder="eternalblue, log4shell, ms17-010 ..."
              style={{ ...S, flex: 1 }} />
            <button onClick={searchModules}
              style={{ padding: "6px 14px", background: "#ff2d5520", border: "1px solid #ff2d5540", borderRadius: 5, color: "#ff2d55", fontSize: 9, cursor: "pointer", fontFamily: "inherit" }}>
              BUSCAR
            </button>
          </div>
          <div style={{ flex: 1, overflowY: "auto" }}>
            {modules.length === 0
              ? <div style={{ color: "#2a3345", fontSize: 9, textAlign: "center", marginTop: 40 }}>Busca un módulo MSF</div>
              : modules.map((m, i) => (
                <div key={i} onClick={() => { setTab("console"); setInput(`use ${m.fullname || m}`); }}
                  style={{ padding: "6px 10px", borderBottom: "1px solid #0a0e18", cursor: "pointer", display: "flex", gap: 8, alignItems: "center" }}
                  onMouseEnter={e => e.currentTarget.style.background = "#0e1424"}
                  onMouseLeave={e => e.currentTarget.style.background = "transparent"}>
                  <span style={{ fontSize: 8, color: "#ff2d55", minWidth: 50 }}>{m.type || ""}</span>
                  <span style={{ fontSize: 8, color: "#c8ccd4", flex: 1, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{m.fullname || m}</span>
                </div>
              ))
            }
          </div>
        </div>
      )}
    </div>
  );
}
