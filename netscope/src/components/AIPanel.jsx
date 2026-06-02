import { useState, useEffect, useRef } from "react";

const AI = "http://localhost:7860";

function MarkdownText({ text }) {
  const parts = text.split(/(```[\s\S]*?```|`[^`\n]+`)/g);
  return (
    <>
      {parts.map((p, i) => {
        if (p.startsWith("```")) {
          const code = p.replace(/^```\w*\n?/, "").replace(/\n?```$/, "");
          return <pre key={i} style={{ background: "#03050a", border: "1px solid #0e1424", borderRadius: 6, padding: "8px 10px", fontSize: 9, overflowX: "auto", margin: "6px 0", color: "#32d74b", lineHeight: 1.5, fontFamily: "monospace", whiteSpace: "pre" }}>{code}</pre>;
        }
        if (p.startsWith("`") && p.endsWith("`")) {
          return <code key={i} style={{ background: "#0a0e18", padding: "1px 5px", borderRadius: 3, color: "#ffd60a", fontSize: 9 }}>{p.slice(1, -1)}</code>;
        }
        return p.split(/(\*\*[^*\n]+\*\*|^#{1,3} .+$)/gm).map((s, j) => {
          if (s.startsWith("**") && s.endsWith("**")) return <strong key={j} style={{ color: "#e5e5e7" }}>{s.slice(2, -2)}</strong>;
          if (/^#{1,3} /.test(s)) return <div key={j} style={{ fontFamily: "'Orbitron'", fontSize: 9, color: "#32d74b", letterSpacing: 1, marginTop: 10, marginBottom: 4 }}>{s.replace(/^#+\s/, "")}</div>;
          return <span key={j}>{s}</span>;
        });
      })}
    </>
  );
}

function ChecklistBlock({ items, page, color, onNavigate, navigated }) {
  const [visible, setVisible] = useState([]);
  const [done,    setDone]    = useState(false);

  useEffect(() => {
    items.forEach((_, i) => {
      setTimeout(() => {
        setVisible(prev => {
          const next = [...prev, i];
          if (next.length === items.length) setDone(true);
          return next;
        });
      }, i * 180);
    });
  }, []);

  useEffect(() => {
    if (done && !navigated && onNavigate && page) {
      setTimeout(() => onNavigate(page), 300);
    }
  }, [done]);

  const c = color || "#32d74b";
  const PAGE_LABELS = { netscope: "NetScope", recon: "Web Recon", obbuilder: "OB Builder", breachscope: "BreachScope", bincheck: "BIN Checker" };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
      <div style={{ fontSize: 7, color: `${c}88`, letterSpacing: 1 }}>INICIANDO</div>
      <div style={{ background: "#060810", border: `1px solid ${c}30`, borderRadius: 8, overflow: "hidden" }}>
        <div style={{ padding: "8px 12px", borderBottom: `1px solid ${c}20`, display: "flex", alignItems: "center", gap: 8 }}>
          <span style={{ fontFamily: "'Orbitron'", fontSize: 10, fontWeight: 900, color: c, letterSpacing: 2 }}>{PAGE_LABELS[page] || page}</span>
          {done && <span style={{ fontSize: 7, color: c, letterSpacing: 1, background: `${c}15`, padding: "2px 7px", borderRadius: 10, border: `1px solid ${c}30` }}>ABIERTO</span>}
        </div>
        <div style={{ padding: "10px 12px", display: "flex", flexDirection: "column", gap: 6 }}>
          {items.map((item, i) => (
            <div key={i} style={{ display: "flex", alignItems: "center", gap: 8, opacity: visible.includes(i) ? 1 : 0.15, transition: "opacity .25s" }}>
              <span style={{ fontSize: 10, color: visible.includes(i) ? c : "#2a3345", flexShrink: 0, width: 14, textAlign: "center" }}>
                {visible.includes(i) ? "✓" : "○"}
              </span>
              <span style={{ fontSize: 9, color: visible.includes(i) ? "#c8ccd4" : "#3a4555", lineHeight: 1.4 }}>{item}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

function ToolBlock({ tool, cmd, lines, done }) {
  const [open, setOpen] = useState(true);
  const endRef = useRef(null);

  useEffect(() => {
    if (open && endRef.current) endRef.current.scrollIntoView({ block: "nearest" });
  }, [lines, open]);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
      <div style={{ fontSize: 7, color: "#ffd60a88", letterSpacing: 1 }}>TOOL EXEC</div>
      <div style={{ background: "#03050a", border: `1px solid ${done ? "#32d74b30" : "#ffd60a30"}`, borderRadius: 7, overflow: "hidden" }}>
        <div
          onClick={() => setOpen(v => !v)}
          style={{ display: "flex", alignItems: "center", gap: 8, padding: "7px 10px", cursor: "pointer", background: "#060810", borderBottom: open ? `1px solid ${done ? "#32d74b20" : "#ffd60a20"}` : "none" }}
        >
          <span style={{ fontSize: 9, fontWeight: 700, color: done ? "#32d74b" : "#ffd60a", fontFamily: "monospace" }}>
            {done ? "✓" : "▸"} {tool.toUpperCase()}
          </span>
          <span style={{ fontSize: 8, color: "#3a4555", fontFamily: "monospace", flex: 1, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{cmd}</span>
          <span style={{ fontSize: 7, color: "#2a3345" }}>{lines.length}L {open ? "▲" : "▼"}</span>
        </div>
        {open && (
          <div style={{ maxHeight: 220, overflowY: "auto", padding: "8px 10px" }}>
            {lines.map((l, i) => (
              <div key={i} style={{ fontSize: 9, color: l.startsWith("[") ? "#ffd60a" : "#32d74b", fontFamily: "monospace", lineHeight: 1.55, whiteSpace: "pre-wrap", wordBreak: "break-all" }}>{l}</div>
            ))}
            {!done && <span ref={endRef} style={{ fontSize: 9, color: "#ffd60a", animation: "aiCursor .6s infinite" }}>█</span>}
            <div ref={done ? endRef : null} />
          </div>
        )}
      </div>
    </div>
  );
}

function Msg({ role, content, streaming, showExport, onExport, onVault }) {
  const isAI = role === "assistant";
  return (
    <div
      style={{ display: "flex", flexDirection: "column", gap: 3, alignItems: isAI ? "flex-start" : "flex-end" }}
    >
      <div style={{ fontSize: 7, color: isAI ? "#32d74b66" : "#3a4555", letterSpacing: 1 }}>
        {isAI ? "H4CK AI" : "TÚ"}
      </div>
      <div style={{
        maxWidth: "93%", background: isAI ? "#080c14" : "#0c1020",
        border: `1px solid ${isAI ? "#0e1424" : "#141c2e"}`,
        borderRadius: isAI ? "3px 10px 10px 10px" : "10px 3px 10px 10px",
        padding: "9px 12px", fontSize: 10, lineHeight: 1.75,
        color: isAI ? "#b8bcc8" : "#e5e5e7", wordBreak: "break-word",
      }}>
        {isAI ? <MarkdownText text={content} /> : content}
        {streaming && (
          <span style={{ display: "inline-block", width: 5, height: 11, background: "#32d74b", marginLeft: 3, animation: "aiCursor .5s infinite", verticalAlign: "text-bottom" }} />
        )}
      </div>
      {isAI && !streaming && showExport && (
        <div style={{ display: "flex", gap: 4, paddingLeft: 2 }}>
          <button onClick={() => onVault(content)} style={exportBtnStyle}>💾 Vault</button>
          <button onClick={() => onExport("txt", content)} style={exportBtnStyle}>TXT</button>
          <button onClick={() => onExport("pdf", content)} style={exportBtnStyle}>PDF</button>
          <button onClick={() => onExport("docx", content)} style={exportBtnStyle}>Word</button>
        </div>
      )}
    </div>
  );
}

const exportBtnStyle = {
  background: "transparent", border: "1px solid #1a2235", borderRadius: 4,
  color: "#4a5568", fontSize: 8, padding: "2px 8px", cursor: "pointer", letterSpacing: 0.5,
};

export default function AIPanel({ onNavigate }) {
  const [chats,    setChats]    = useState([]);
  const [activeId, setActiveId] = useState(null);
  const [msgs,     setMsgs]     = useState([]);
  const [models,   setModels]   = useState([]);
  const [model,    setModel]    = useState("dolphin-llama3");
  const [input,    setInput]    = useState("");
  const [thinking, setThinking] = useState(false);
  const [streamBuf,setStreamBuf]= useState("");
  const [progress, setProgress] = useState("");
  const [rulesOpen,setRulesOpen]= useState(false);
  const [rules,    setRules]    = useState("");

  const [agentGoal,  setAgentGoal]  = useState("");

  const scrollRef    = useRef(null);
  const inputRef     = useRef(null);
  const toolIdxRef   = useRef(-1);
  const activeIdRef  = useRef(null);
  const thinkingRef  = useRef(false);
  const abortRef     = useRef(null);
  const genRef       = useRef(0);

  const [exportMenu,  setExportMenu]  = useState(null); // index of msg showing export menu
  const [vaultNotif,  setVaultNotif]  = useState("");   // vault saved notification text

  useEffect(() => {
    if (scrollRef.current) scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
  }, [msgs, streamBuf]);

  // Keep refs synced
  useEffect(() => { activeIdRef.current  = activeId;  }, [activeId]);
  useEffect(() => { thinkingRef.current  = thinking;  }, [thinking]);

  // Listen for tool results → auto-feed to AI
  useEffect(() => {
    const handler = (e) => {
      const { tool, type, device } = e.detail;
      if (type === "scan_complete" && device) {
        const ports = device.ports?.join(", ") || "ninguno";
        const vulns = device.vulns?.join(", ") || "ninguna";
        const summary =
          `[NetScope → resultado de escaneo]\n` +
          `IP: ${device.ip} | Org: ${device.org} | ${device.country}\n` +
          `Dispositivo: ${device.deviceType} | OS: ${device.os}\n` +
          `Score de riesgo: ${device.score}/100${device.honeypot ? " ⚠ HONEYPOT" : ""}\n` +
          `Puertos abiertos: ${ports}\n` +
          `CVEs: ${vulns}` +
          (device.hostnames?.length ? `\nHostnames: ${device.hostnames.join(", ")}` : "") +
          `\n\nAnaliza estos resultados y dime qué hacer a continuación para alcanzar el objetivo.`;
        autoSend(summary);
      }
    };
    window.addEventListener("h4ck:result", handler);
    return () => window.removeEventListener("h4ck:result", handler);
  }, []);

  useEffect(() => { loadModels(); loadChats(); }, []);

  async function loadModels() {
    try {
      const d = await fetch(`${AI}/api/models`).then(r => r.json());
      const list = d.models || [];
      setModels(list);
      if (list.length) setModel(list[0]);
    } catch {}
  }

  async function loadChats() {
    try {
      const d = await fetch(`${AI}/api/chats`).then(r => r.json());
      const list = d.chats || [];
      setChats(list);
      if (list.length) { setActiveId(list[0].id); loadMsgs(list[0].id); }
      else newChat(true);
    } catch {}
  }

  async function newChat(silent = false) {
    try {
      const chat = await fetch(`${AI}/api/chats`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: "Nuevo chat", model }),
      }).then(r => r.json());
      setChats(prev => [chat, ...prev]);
      setActiveId(chat.id);
      setMsgs([]);
      setStreamBuf("");
      if (!silent) inputRef.current?.focus();
    } catch {}
  }

  async function deleteChat(cid, e) {
    e.stopPropagation();
    try {
      await fetch(`${AI}/api/chats/${cid}`, { method: "DELETE" });
      setChats(prev => {
        const remaining = prev.filter(c => c.id !== cid);
        if (cid === activeId) {
          if (remaining.length) { setActiveId(remaining[0].id); loadMsgs(remaining[0].id); }
          else { newChat(true); }
        }
        return remaining;
      });
    } catch {}
  }

  async function loadMsgs(cid) {
    try {
      const d = await fetch(`${AI}/api/chats/${cid}`).then(r => r.json());
      const history = d.history || [];
      const out = [];
      for (const [u, a] of history) {
        out.push({ role: "user", content: u });
        out.push({ role: "assistant", content: a });
      }
      setMsgs(out);
    } catch {}
  }

  function switchChat(cid) {
    if (cid === activeId) return;
    setActiveId(cid); setMsgs([]); setStreamBuf(""); setProgress("");
    loadMsgs(cid);
  }

  async function send() {
    const text = input.trim();
    if (!text || !activeId) return;

    // Abort any in-progress generation
    abortRef.current?.abort();
    const myGen = ++genRef.current;
    const ctrl = new AbortController();
    abortRef.current = ctrl;

    setInput("");
    setMsgs(prev => [...prev, { role: "user", content: text }]);
    setThinking(true); setStreamBuf(""); setProgress("");
    toolIdxRef.current = -1;

    let full = "";

    try {
      const resp = await fetch(`${AI}/api/chats/${activeId}/send`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message: text, model }),
        signal: ctrl.signal,
      });
      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let buf = "";

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        const lines = buf.split("\n");
        buf = lines.pop();

        for (const line of lines) {
          if (!line.startsWith("data: ")) continue;
          let data; try { data = JSON.parse(line.slice(6)); } catch { continue; }

          if (data.type === "agent_cmd") {
            if (data.goal) setAgentGoal(data.goal);
            const delay = data.delayed ? 600 : 0;
            setTimeout(() => window.dispatchEvent(new CustomEvent("h4ck:cmd", { detail: data })), delay);
          } else if (data.type === "checklist") {
            setMsgs(prev => [...prev, { role: "checklist", page: data.page, color: data.color, items: data.items, navigated: false }]);
          } else if (data.type === "action") {
            if (data.action === "navigate" && onNavigate) onNavigate(data.page);
            setMsgs(prev => prev.map(m => m.role === "checklist" && m.page === data.page ? { ...m, navigated: true } : m));
          } else if (data.type === "tool_start") {
            setMsgs(prev => {
              const next = [...prev, { role: "tool", tool: data.tool, cmd: data.cmd, target: data.target, lines: [], done: false }];
              toolIdxRef.current = next.length - 1;
              return next;
            });
          } else if (data.type === "tool_line") {
            setMsgs(prev => {
              const updated = [...prev];
              const idx = toolIdxRef.current;
              if (idx >= 0 && updated[idx]?.role === "tool") {
                updated[idx] = { ...updated[idx], lines: [...updated[idx].lines, data.line] };
              }
              return updated;
            });
          } else if (data.type === "tool_end") {
            setMsgs(prev => {
              const updated = [...prev];
              const idx = toolIdxRef.current;
              if (idx >= 0) updated[idx] = { ...updated[idx], done: true };
              return updated;
            });
            toolIdxRef.current = -1;
          } else if (data.type === "vault_saved") {
            setVaultNotif(`Guardado: ${data.category}`);
            setTimeout(() => setVaultNotif(""), 3000);
          } else if (data.type === "token") {
            full += data.t;
            setStreamBuf(full);
          } else if (data.type === "progress") {
            setProgress(data.msg);
          } else if (data.type === "rename") {
            setChats(prev => prev.map(c => c.id === activeId ? { ...c, name: data.name } : c));
          } else if (data.type === "done") {
            setStreamBuf(""); setProgress("");
          }
        }
      }
    } catch (e) {
      if (e.name !== "AbortError") {
        full = "";
        setMsgs(prev => [...prev, { role: "assistant", content: "Error: no se pudo conectar con el AI core (localhost:7860)." }]);
      }
    } finally {
      if (genRef.current === myGen) {
        if (full) setMsgs(prev => [...prev, { role: "assistant", content: full }]);
        setStreamBuf(""); setProgress("");
        setThinking(false);
        abortRef.current = null;
        inputRef.current?.focus();
      }
    }
  }

  async function autoSend(message) {
    if (thinkingRef.current) {
      setTimeout(() => autoSend(message), 2500);
      return;
    }
    const cid = activeIdRef.current;
    if (!cid) return;
    thinkingRef.current = true;
    setThinking(true);
    setMsgs(prev => [...prev, { role: "user", content: message }]);
    setStreamBuf(""); setProgress("");

    try {
      const resp = await fetch(`${AI}/api/chats/${cid}/send`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message, model }),
      });
      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let buf = "", full = "";
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        const lines = buf.split("\n"); buf = lines.pop();
        for (const line of lines) {
          if (!line.startsWith("data: ")) continue;
          let data; try { data = JSON.parse(line.slice(6)); } catch { continue; }
          if (data.type === "token") { full += data.t; setStreamBuf(full); }
          else if (data.type === "agent_cmd") {
            if (data.goal) setAgentGoal(data.goal);
            const delay = data.delayed ? 600 : 0;
            setTimeout(() => window.dispatchEvent(new CustomEvent("h4ck:cmd", { detail: data })), delay);
          }
          else if (data.type === "vault_saved") {
            setVaultNotif(`Guardado: ${data.category}`);
            setTimeout(() => setVaultNotif(""), 3000);
          }
          else if (data.type === "action" && data.action === "navigate" && onNavigate) {
            onNavigate(data.page);
          }
          else if (data.type === "done") {
            if (full) setMsgs(prev => [...prev, { role: "assistant", content: full }]);
            setStreamBuf(""); setProgress("");
          }
        }
      }
    } catch {}
    finally { setThinking(false); thinkingRef.current = false; }
  }

  async function openRules() {
    try { const d = await fetch(`${AI}/api/rules`).then(r => r.json()); setRules(d.rules || ""); } catch {}
    setRulesOpen(true);
  }
  async function saveRules() {
    await fetch(`${AI}/api/rules`, { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ rules }) });
    setRulesOpen(false);
  }

  async function exportMsg(content, fmt, title) {
    try {
      const resp = await fetch(`${AI}/api/report/export`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ content, format: fmt, title }),
      });
      if (!resp.ok) return;
      const blob = await resp.blob();
      const ext  = fmt === "docx" ? "docx" : fmt;
      const url  = URL.createObjectURL(blob);
      const a    = document.createElement("a");
      a.href     = url;
      a.download = `h4ck-report-${Date.now()}.${ext}`;
      a.click();
      URL.revokeObjectURL(url);
      setExportMenu(null);
    } catch {}
  }

  async function saveToVault(content, title) {
    try {
      const resp = await fetch(`${AI}/api/vault/save`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ content, category: "Conocimiento", title }),
      });
      if (resp.ok) {
        setVaultNotif("Guardado en vault");
        setTimeout(() => setVaultNotif(""), 2500);
      }
    } catch {}
  }

  async function reindexVault() {
    try {
      const resp = await fetch(`${AI}/api/vault/reindex`, { method: "POST" });
      const d    = await resp.json();
      setVaultNotif(d.ok ? `Vault indexado: ${d.indexed} fragmentos` : (d.msg || "Vault vacío"));
      setTimeout(() => setVaultNotif(""), 4000);
    } catch {}
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", height: "100vh", background: "#060810", color: "#e5e5e7", fontFamily: "'IBM Plex Mono','JetBrains Mono',monospace", position: "relative" }}>
      <style>{`
        @keyframes aiCursor { 0%,100%{opacity:1} 50%{opacity:0} }
        @keyframes aiPulse  { 0%,100%{opacity:.4} 50%{opacity:1} }
      `}</style>

      {/* HEADER */}
      <div style={{ height: 44, display: "flex", alignItems: "center", gap: 8, padding: "0 12px", borderBottom: "1px solid #0e1424", flexShrink: 0 }}>
        <span style={{ fontFamily: "'Orbitron'", fontSize: 11, fontWeight: 900, color: "#32d74b", letterSpacing: 2 }}>H4CK AI</span>
        <div style={{ flex: 1 }} />
        <select value={model} onChange={e => setModel(e.target.value)} style={{ background: "#0a0e18", border: "1px solid #12182a", borderRadius: 5, color: "#6a7585", fontSize: 8, padding: "3px 6px", outline: "none", cursor: "pointer", maxWidth: 130, letterSpacing: 0.5 }}>
          {models.length ? models.map(m => <option key={m} value={m}>{m}</option>) : <option value="dolphin-llama3">dolphin-llama3</option>}
        </select>
        <button onClick={reindexVault} title="Reindexar vault" style={btn}>⟳</button>
        <button onClick={openRules} title="Mis Reglas" style={btn}>⚙</button>
        <button onClick={() => newChat()} title="Nuevo chat" style={btn}>+</button>
      </div>

      {/* AGENT GOAL BANNER */}
      {agentGoal && (
        <div style={{ padding: "5px 12px", background: "#32d74b0c", borderBottom: "1px solid #32d74b25", display: "flex", alignItems: "center", gap: 8, flexShrink: 0 }}>
          <span style={{ width: 5, height: 5, borderRadius: "50%", background: "#32d74b", flexShrink: 0, boxShadow: "0 0 5px #32d74b", animation: "aiPulse 1.5s infinite" }} />
          <span style={{ fontSize: 8, color: "#32d74b", letterSpacing: 0.5, flex: 1, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>OBJETIVO: {agentGoal}</span>
          <button onClick={() => setAgentGoal("")} style={{ background: "transparent", border: "none", color: "#32d74b66", fontSize: 10, cursor: "pointer", padding: 0 }}>×</button>
        </div>
      )}

      {/* CHAT TABS */}
      <div style={{ display: "flex", gap: 3, padding: "5px 10px", overflowX: "auto", flexShrink: 0, borderBottom: "1px solid #0e1424", scrollbarWidth: "none" }}>
        {chats.slice(0, 12).map(c => (
          <div key={c.id} style={{ display: "flex", alignItems: "center", gap: 0, background: c.id === activeId ? "#32d74b18" : "transparent", border: `1px solid ${c.id === activeId ? "#32d74b40" : "#0e1424"}`, borderRadius: 5, overflow: "hidden", flexShrink: 0 }}>
            <button onClick={() => switchChat(c.id)} title={c.name} style={{ padding: "3px 8px", fontSize: 8, whiteSpace: "nowrap", maxWidth: 80, overflow: "hidden", textOverflow: "ellipsis", background: "transparent", border: "none", color: c.id === activeId ? "#32d74b" : "#4a5568", cursor: "pointer", letterSpacing: 0.5 }}>
              {c.name || "Chat"}
            </button>
            <button onClick={e => deleteChat(c.id, e)} title="Cerrar chat" style={{ padding: "3px 5px 3px 2px", background: "transparent", border: "none", color: "#2a3345", cursor: "pointer", fontSize: 9, lineHeight: 1 }}>×</button>
          </div>
        ))}
      </div>

      {/* MESSAGES */}
      <div ref={scrollRef} style={{ flex: 1, overflowY: "auto", padding: "14px 12px", display: "flex", flexDirection: "column", gap: 14 }}>
        {msgs.length === 0 && !thinking && (
          <div style={{ flex: 1, display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", gap: 10, opacity: 0.35, paddingTop: 60 }}>
            <div style={{ fontSize: 36 }}>⬡</div>
            <div style={{ fontFamily: "'Orbitron'", fontSize: 10, color: "#32d74b", letterSpacing: 3 }}>H4CK AI</div>
            <div style={{ fontSize: 9, color: "#3a4555", textAlign: "center", lineHeight: 1.8 }}>
              Tu IA personal con acceso a:<br />
              nmap · nikto · gobuster · sqlmap · hydra<br />
              <span style={{ color: "#2a3345" }}>NetScope · WebRecon · BreachScope · OBBuilder</span>
            </div>
          </div>
        )}

        {msgs.map((m, i) => {
          if (m.role === "tool")      return <ToolBlock key={i} tool={m.tool} cmd={m.cmd} lines={m.lines} done={m.done} />;
          if (m.role === "checklist") return <ChecklistBlock key={i} items={m.items} page={m.page} color={m.color} onNavigate={onNavigate} navigated={m.navigated} />;
          return (
            <div
              key={i}
              onMouseEnter={() => m.role === "assistant" && setExportMenu(i)}
              onMouseLeave={() => setExportMenu(null)}
            >
              <Msg
                role={m.role}
                content={m.content}
                showExport={exportMenu === i}
                onExport={(fmt, content) => exportMsg(content, fmt, (m.content || "").slice(0, 50))}
                onVault={(content) => saveToVault(content, (m.content || "").slice(0, 50))}
              />
            </div>
          );
        })}

        {thinking && (
          <>
            {progress && <div style={{ fontSize: 9, color: "#ffd60a", display: "flex", alignItems: "center", gap: 6 }}><span style={{ animation: "aiPulse 1s infinite" }}>▸</span>{progress}</div>}
            {streamBuf
              ? <Msg role="assistant" content={streamBuf} streaming />
              : <div style={{ display: "flex", gap: 3, alignItems: "center", paddingLeft: 2 }}>
                  {[0, 0.2, 0.4].map(d => <span key={d} style={{ width: 5, height: 5, borderRadius: "50%", background: "#32d74b", animation: `aiPulse .8s infinite ${d}s` }} />)}
                </div>
            }
          </>
        )}
      </div>

      {/* INPUT */}
      <div style={{ padding: "10px 12px", borderTop: "1px solid #0e1424", flexShrink: 0 }}>
        <div style={{ display: "flex", gap: 8, alignItems: "flex-end" }}>
          <textarea
            ref={inputRef} value={input}
            onChange={e => setInput(e.target.value)}
            onKeyDown={e => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); send(); } }}
            placeholder={thinking ? "Escribe para interrumpir y redirigir…" : 'Pregunta o ejecuta: "corre nmap en 192.168.1.1"'}
            rows={2}
            style={{ flex: 1, background: "#0a0e18", border: `1px solid ${thinking ? "#ffd60a30" : "#12182a"}`, borderRadius: 8, padding: "8px 10px", color: "#e5e5e7", fontSize: 10, fontFamily: "inherit", resize: "none", outline: "none", lineHeight: 1.5 }}
          />
          <button
            onClick={thinking && !input.trim() ? () => abortRef.current?.abort() : send}
            disabled={!thinking && !input.trim()}
            style={{
              background: thinking ? (input.trim() ? "#32d74b" : "#ff2d5518") : (input.trim() ? "#32d74b" : "#0a0e18"),
              border: `1px solid ${thinking ? (input.trim() ? "#32d74b" : "#ff2d5544") : (input.trim() ? "#32d74b" : "#12182a")}`,
              borderRadius: 8, padding: "0 14px", height: 52,
              color: thinking ? (input.trim() ? "#060810" : "#ff2d55") : (input.trim() ? "#060810" : "#4a5568"),
              fontSize: thinking && !input.trim() ? 16 : 14, fontWeight: 900, cursor: (!thinking && !input.trim()) ? "default" : "pointer", transition: "all .12s",
            }}>
            {thinking ? (input.trim() ? "↵" : "⏹") : "↵"}
          </button>
        </div>
      </div>

      {vaultNotif && (
        <div style={{
          position: "absolute", bottom: 72, left: "50%", transform: "translateX(-50%)",
          background: "#32d74b18", border: "1px solid #32d74b44", borderRadius: 6,
          padding: "5px 16px", fontSize: 9, color: "#32d74b", letterSpacing: 1,
          pointerEvents: "none", zIndex: 50, whiteSpace: "nowrap",
        }}>
          ✓ {vaultNotif}
        </div>
      )}

      {/* RULES MODAL */}
      {rulesOpen && (
        <div style={{ position: "absolute", inset: 0, background: "#060810f4", zIndex: 100, display: "flex", flexDirection: "column" }}>
          <div style={{ padding: "14px", borderBottom: "1px solid #0e1424", display: "flex", alignItems: "center" }}>
            <span style={{ fontFamily: "'Orbitron'", fontSize: 10, color: "#32d74b", letterSpacing: 2, flex: 1 }}>MIS REGLAS</span>
            <button onClick={() => setRulesOpen(false)} style={{ ...btn, fontSize: 14 }}>✕</button>
          </div>
          <div style={{ fontSize: 8, color: "#3a4555", letterSpacing: 1, padding: "8px 14px 0" }}>
            Estas reglas se inyectan en cada mensaje como personalidad base de la IA.
          </div>
          <textarea value={rules} onChange={e => setRules(e.target.value)} style={{ flex: 1, background: "transparent", border: "none", color: "#c8ccd4", fontSize: 10, fontFamily: "inherit", padding: "10px 14px", resize: "none", outline: "none", lineHeight: 1.75 }} />
          <div style={{ padding: "12px 14px", borderTop: "1px solid #0e1424", display: "flex", justifyContent: "flex-end", gap: 8 }}>
            <button onClick={() => setRulesOpen(false)} style={{ ...btn, padding: "6px 14px" }}>Cancelar</button>
            <button onClick={saveRules} style={{ background: "#32d74b", border: "none", borderRadius: 6, padding: "6px 20px", color: "#060810", fontSize: 10, fontWeight: 700, letterSpacing: 1, cursor: "pointer" }}>GUARDAR</button>
          </div>
        </div>
      )}
    </div>
  );
}

const btn = { background: "transparent", border: "1px solid #12182a", borderRadius: 5, color: "#4a5568", fontSize: 11, padding: "3px 8px", cursor: "pointer" };
