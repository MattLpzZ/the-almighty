import { useWorkspace } from "../context/WorkspaceContext.jsx";

const TOOL_META = {
  mission:     { icon: "◎", label: "MISSION",  color: "#ff2d55" },
  netscope:    { icon: "⬡", label: "NETSCOPE", color: "#32d74b" },
  recon:       { icon: "🕷", label: "RECON",    color: "#0a84ff" },
  obbuilder:   { icon: "⚙", label: "OB",       color: "#bf5af2" },
  breachscope: { icon: "💧", label: "BREACH",   color: "#ff2d55" },
  bincheck:    { icon: "💳", label: "BIN",      color: "#bf5af2" },
  msf:         { icon: "💥", label: "MSF",      color: "#ff2d55" },
  shells:      { icon: "🐚", label: "SHELLS",   color: "#32d74b" },
  dirfuzzer:   { icon: "📂", label: "FUZZER",   color: "#0a84ff" },
  vulnscan:    { icon: "🔬", label: "NIKTO",    color: "#ff9f0a" },
  sqli:        { icon: "💉", label: "SQLI",     color: "#bf5af2" },
  bruteforce:  { icon: "🔑", label: "HYDRA",    color: "#ff6b35" },
  payloadgen:  { icon: "⚡", label: "PAYLOAD",  color: "#ffd60a" },
};

const EVENT_COLORS = {
  info:    "#4a5568",
  target:  "#0a84ff",
  session: "#32d74b",
  loot:    "#ffd60a",
  error:   "#ff2d55",
  warn:    "#ff9f0a",
};

export default function LiveFooter({ page, onNavigate, aiStatus, vaultDocs }) {
  const { events, activeTools } = useWorkspace();
  const recentEvents = [...events].reverse().slice(0, 4);

  return (
    <div style={{
      height: 52, flexShrink: 0,
      background: "#02040a",
      borderTop: "1px solid #0b0f1a",
      display: "flex", alignItems: "center",
      padding: "0 10px", gap: 6,
      fontFamily: "'IBM Plex Mono',monospace",
      overflow: "hidden",
      zIndex: 100,
    }}>

      {/* ── TASKBAR ─────────────────────────────────────────────── */}
      <div style={{ display: "flex", gap: 2, alignItems: "center", flexShrink: 0, overflowX: "auto" }}>
        {Object.entries(TOOL_META).map(([id, meta]) => {
          const active  = page === id;
          const running = activeTools[id];
          return (
            <button key={id} onClick={() => onNavigate(id)} title={meta.label}
              style={{
                display: "flex", alignItems: "center", gap: 3,
                padding: "3px 7px", borderRadius: 4,
                background: active ? `${meta.color}18` : "transparent",
                border: `1px solid ${active ? meta.color + "44" : "#0d1020"}`,
                color: active ? meta.color : "#222a38",
                cursor: "pointer", fontSize: 7, letterSpacing: 0.5,
                transition: "all .1s", whiteSpace: "nowrap", flexShrink: 0,
              }}>
              <span style={{ fontSize: 9 }}>{meta.icon}</span>
              <span style={{ fontWeight: active ? 700 : 400 }}>{meta.label}</span>
              {running && (
                <span style={{
                  width: 4, height: 4, borderRadius: "50%",
                  background: meta.color, flexShrink: 0,
                  animation: "fpulse 1.2s ease-in-out infinite",
                }} />
              )}
            </button>
          );
        })}
      </div>

      {/* ── DIVIDER ─────────────────────────────────────────────── */}
      <div style={{ width: 1, height: 28, background: "#0b0f1a", flexShrink: 0 }} />

      {/* ── LIVE FEED ───────────────────────────────────────────── */}
      <div style={{ flex: 1, overflow: "hidden", display: "flex", gap: 14, alignItems: "center", minWidth: 0 }}>
        {recentEvents.length === 0
          ? <span style={{ fontSize: 7, color: "#111928", letterSpacing: 1 }}>LIVE FEED — sin actividad</span>
          : recentEvents.map((ev, i) => (
            <span key={i} style={{
              fontSize: 7, whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis",
              maxWidth: 300, letterSpacing: 0.3,
              color: i === 0 ? (EVENT_COLORS[ev.type] || "#4a5568") : "#1a2235",
              flexShrink: i === 0 ? 0 : 1,
            }}>
              <span style={{ color: "#1a2235" }}>{ev.time} </span>
              <span style={{ color: i === 0 ? "#2a3345" : "#111928" }}>[{ev.tool}] </span>
              {ev.msg}
            </span>
          ))
        }
      </div>

      {/* ── DIVIDER ─────────────────────────────────────────────── */}
      <div style={{ width: 1, height: 28, background: "#0b0f1a", flexShrink: 0 }} />

      {/* ── STATUS ──────────────────────────────────────────────── */}
      <div style={{ display: "flex", alignItems: "center", gap: 8, flexShrink: 0 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 4 }}>
          <span style={{
            width: 5, height: 5, borderRadius: "50%",
            background: aiStatus === "online" ? "#32d74b" : "#ff2d55",
            boxShadow: aiStatus === "online" ? "0 0 5px #32d74b80" : "none",
            flexShrink: 0,
          }} />
          <span style={{ fontSize: 7, letterSpacing: 1,
            color: aiStatus === "online" ? "#32d74b" : "#ff2d55" }}>
            {aiStatus === "online" ? "AI" : "AI OFF"}
          </span>
        </div>
        {vaultDocs > 0 && (
          <span style={{ fontSize: 7, color: "#2a3345", letterSpacing: 0.5 }}>
            📚 {vaultDocs}
          </span>
        )}
        <span style={{ fontSize: 7, color: "#1a2235" }}>v2</span>
      </div>
    </div>
  );
}
