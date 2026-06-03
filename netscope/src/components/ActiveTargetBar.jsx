import { useState } from "react";
import { useWorkspace } from "../context/WorkspaceContext.jsx";

export default function ActiveTargetBar() {
  const { activeTarget, setActiveTarget, launchTool } = useWorkspace();
  const [editing, setEditing] = useState(false);
  const [draft,   setDraft]   = useState("");

  function startEdit() {
    setDraft(activeTarget || "");
    setEditing(true);
  }

  function confirm() {
    if (draft.trim()) setActiveTarget(draft.trim());
    setEditing(false);
  }

  function clear() {
    setActiveTarget("");
    setEditing(false);
  }

  const QUICK_TOOLS = [
    { id: "netscope",   label: "NetScope",    icon: "⬡" },
    { id: "vulnscan",   label: "Vuln",        icon: "🔬" },
    { id: "dirfuzzer",  label: "DirFuzz",     icon: "📂" },
    { id: "bruteforce", label: "Brute",       icon: "🔑" },
    { id: "sqli",       label: "SQLi",        icon: "💉" },
    { id: "recon",      label: "Recon",       icon: "🕷" },
    { id: "msf",        label: "MSF",         icon: "💥" },
  ];

  return (
    <div style={{
      height: 36, flexShrink: 0,
      background: "#03050c",
      borderBottom: "1px solid #0e1424",
      display: "flex", alignItems: "center",
      padding: "0 12px", gap: 8,
      fontFamily: "'IBM Plex Mono',monospace",
    }}>
      {/* Label */}
      <span style={{ fontSize: 7, color: activeTarget ? "#32d74b" : "#2a3345", letterSpacing: 1.5, whiteSpace: "nowrap", fontWeight: 700 }}>
        ⊙ TARGET
      </span>

      {/* Target display / edit */}
      {editing ? (
        <input
          autoFocus
          value={draft}
          onChange={e => setDraft(e.target.value)}
          onKeyDown={e => { if (e.key === "Enter") confirm(); if (e.key === "Escape") setEditing(false); }}
          onBlur={confirm}
          placeholder="192.168.1.50 o dominio.com"
          style={{
            background: "#060810", border: "1px solid #32d74b50",
            borderRadius: 4, padding: "3px 8px",
            color: "#32d74b", fontSize: 10, fontFamily: "inherit",
            width: 220, outline: "none",
          }}
        />
      ) : (
        <button onClick={startEdit} style={{
          background: activeTarget ? "#32d74b12" : "#0b0f1a",
          border: `1px solid ${activeTarget ? "#32d74b40" : "#1a2540"}`,
          borderRadius: 4, padding: "3px 10px",
          color: activeTarget ? "#32d74b" : "#3a4555",
          fontSize: 10, fontFamily: "inherit", cursor: "pointer",
          minWidth: 180, textAlign: "left",
        }}>
          {activeTarget || "— sin target —"}
        </button>
      )}

      {/* Clear */}
      {activeTarget && !editing && (
        <button onClick={clear} style={{ background: "transparent", border: "none", color: "#3a4555", fontSize: 12, cursor: "pointer", lineHeight: 1 }}>✕</button>
      )}

      {/* Separator */}
      {activeTarget && <div style={{ width: 1, height: 16, background: "#1a2540", flexShrink: 0 }} />}

      {/* Quick launch buttons — only visible when target is set */}
      {activeTarget && QUICK_TOOLS.map(t => (
        <button key={t.id}
          onClick={() => launchTool(t.id, { value: activeTarget })}
          title={`Abrir ${t.label} con ${activeTarget}`}
          style={{
            fontSize: 7, padding: "2px 8px",
            background: "#0b0f1a", border: "1px solid #1a2540",
            borderRadius: 4, color: "#8e8e93", cursor: "pointer",
            fontFamily: "inherit", whiteSpace: "nowrap",
            display: "flex", alignItems: "center", gap: 3,
          }}
          onMouseEnter={e => { e.currentTarget.style.borderColor = "#32d74b50"; e.currentTarget.style.color = "#32d74b"; }}
          onMouseLeave={e => { e.currentTarget.style.borderColor = "#1a2540"; e.currentTarget.style.color = "#8e8e93"; }}>
          {t.icon} {t.label}
        </button>
      ))}
    </div>
  );
}
