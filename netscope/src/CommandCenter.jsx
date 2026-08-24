import { useState, useEffect, useRef, useCallback } from "react";
import { useWorkspace } from "./context/WorkspaceContext.jsx";
import AIPanel          from "./components/AIPanel.jsx";
import TargetBoard      from "./components/TargetBoard.jsx";
import NetScopeApp      from "./NetScopeApp.jsx";
import TargetProfiler   from "./pages/TargetProfiler.jsx";
import LeadHunter       from "./pages/LeadHunter.jsx";
import PaymentChecker   from "./pages/PaymentChecker.jsx";
import DorkGenerator    from "./pages/DorkGenerator.jsx";
import BINChecker       from "./pages/BINChecker.jsx";

const AI_URL = "http://localhost:7860";

const TOOLS = [
  { id: "netscope",  icon: "⬡", label: "NETSCOPE",  sub: "Network Map",    color: "#32d74b", C: NetScopeApp    },
  { id: "profiler",  icon: "⊙", label: "PROFILER",  sub: "Domain Intel",   color: "#0a84ff", C: TargetProfiler },
  { id: "leads",     icon: "◈", label: "LEADS",     sub: "CVE → Targets",  color: "#bf5af2", C: LeadHunter     },
  { id: "payment",   icon: "◉", label: "PAYMENT",   sub: "Gateway Audit",  color: "#ff9f0a", C: PaymentChecker },
  { id: "dorks",     icon: "◎", label: "DORKS",     sub: "Search Intel",   color: "#ff2d55", C: DorkGenerator  },
];


export default function CommandCenter() {
  const {
    activeTarget, setActiveTarget,
    boardOpen, setBoardOpen,
    findings, cves, targets,
  } = useWorkspace();

  const [openTool,    setOpenTool]    = useState(null);
  const [mountedTools, setMountedTools] = useState(new Set());
  const [aiOpen,      setAiOpen]      = useState(false);
  const [aiStatus,    setAiStatus]    = useState("checking");
  const [draft,       setDraft]       = useState("");
  const inputRef     = useRef(null);
  const lastToolRef  = useRef(TOOLS[0]);

  useEffect(() => {
    const check = () => fetch(`${AI_URL}/api/models`)
      .then(r => setAiStatus(r.ok ? "online" : "error"))
      .catch(() => setAiStatus("offline"));
    check();
    const t = setInterval(check, 30000);
    return () => clearInterval(t);
  }, []);

  useEffect(() => {
    const h = e => {
      const page = e.detail?.page;
      const tool = TOOLS.find(t => t.id === page);
      if (tool) setOpenTool(tool);
    };
    window.addEventListener("h4ck:navigate", h);
    return () => window.removeEventListener("h4ck:navigate", h);
  }, []);

  const openT = useCallback(tool => {
    setOpenTool(prev => {
      const next = prev?.id === tool.id ? null : tool;
      if (next) {
        lastToolRef.current = next;
        setMountedTools(s => new Set([...s, next.id]));
      }
      return next;
    });
  }, []);

  function confirmTarget() {
    const v = draft.trim();
    if (v) { setActiveTarget(v); setDraft(""); }
  }

  const aiColor   = { online: "#32d74b", checking: "#ffd60a", offline: "#ff2d55", error: "#ff6b35" }[aiStatus];
  const totalExp  = findings.length + cves.length;
  const rightOpen = aiOpen || boardOpen;
  const displayTool = openTool || lastToolRef.current;

  return (
    <div style={{ width: "100vw", height: "100vh", background: "#050710",
                  position: "relative", overflow: "hidden",
                  fontFamily: "'IBM Plex Mono',monospace" }}>
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@300;400;500;600;700&family=Orbitron:wght@400;700;900&display=swap');
        *{box-sizing:border-box;margin:0;padding:0}
        ::-webkit-scrollbar{width:3px;height:3px}
        ::-webkit-scrollbar-track{background:#050710}
        ::-webkit-scrollbar-thumb{background:#1a2235;border-radius:2px}
        button,input,select{font-family:inherit}
        @keyframes fadeIn{from{opacity:0;transform:translateY(4px)}to{opacity:1;transform:translateY(0)}}
        @keyframes pulse{0%,100%{opacity:.4}50%{opacity:1}}
        @keyframes dashMove{from{stroke-dashoffset:0}to{stroke-dashoffset:-20}}
      `}</style>

      {/* ── DARK DOT GRID BACKGROUND ── */}
      <div style={{
        position: "absolute", inset: 0, pointerEvents: "none",
        backgroundImage: "radial-gradient(circle, #1a2540 1px, transparent 1px)",
        backgroundSize: "28px 28px",
        opacity: 0.35,
      }} />

      {/* ── TOP BAR ── */}
      <div style={{
        position: "absolute", top: 0, left: 0, right: 0, height: 42,
        background: "rgba(5,7,16,.9)", backdropFilter: "blur(12px)",
        borderBottom: "1px solid #0d1322",
        display: "flex", alignItems: "center", padding: "0 12px", gap: 10,
        zIndex: 200,
      }}>
        {/* Logo */}
        <div style={{ display: "flex", alignItems: "center", gap: 7, flexShrink: 0 }}>
          <div style={{ width: 24, height: 24, borderRadius: 5,
                        background: "#32d74b0e", border: "1px solid #32d74b28",
                        display: "flex", alignItems: "center", justifyContent: "center",
                        fontSize: 11, color: "#32d74b" }}>⬡</div>
          <span style={{ fontFamily: "'Orbitron'", fontSize: 10, fontWeight: 900,
                          color: "#e5e5e7", letterSpacing: 2 }}>
            H4CK<span style={{ color: "#32d74b" }}>OS</span>
          </span>
        </div>

        <div style={{ width: 1, height: 16, background: "#151d2e", flexShrink: 0 }} />

        {/* Target input */}
        <div style={{ display: "flex", alignItems: "center", gap: 5, flex: 1, maxWidth: 360 }}>
          <span style={{ fontSize: 6, color: activeTarget ? "#32d74b" : "#1e2a3a", letterSpacing: 1.5, fontWeight: 700 }}>
            TARGET
          </span>
          <input ref={inputRef}
            value={draft || activeTarget}
            onChange={e => setDraft(e.target.value)}
            onFocus={e => { setDraft(e.target.value); e.target.select(); }}
            onKeyDown={e => { if (e.key === "Enter") confirmTarget(); if (e.key === "Escape") { setDraft(""); inputRef.current?.blur(); } }}
            onBlur={() => { if (!draft) setDraft(""); }}
            placeholder="dominio.com o IP — Enter para activar"
            style={{
              flex: 1, background: "transparent", border: "none",
              borderBottom: `1px solid ${activeTarget ? "#32d74b35" : "#151d2e"}`,
              padding: "2px 4px", color: activeTarget ? "#32d74b" : "#6a7585",
              fontSize: 9, outline: "none",
            }} />
          {activeTarget && (
            <button onClick={() => { setActiveTarget(""); setDraft(""); }}
              style={{ background: "none", border: "none", color: "#2a3345", fontSize: 9, cursor: "pointer" }}>✕</button>
          )}
        </div>

        <div style={{ flex: 1 }} />

        {/* AI status */}
        <div style={{ display: "flex", alignItems: "center", gap: 3, fontSize: 6, color: aiColor }}>
          <span style={{ width: 5, height: 5, borderRadius: "50%", background: aiColor,
                         boxShadow: aiStatus === "online" ? `0 0 5px ${aiColor}` : "none" }} />
          AI {aiStatus === "online" ? "ON" : aiStatus.toUpperCase()}
        </div>

        {/* Panel toggles */}
        {[
          { k: "exp", l: totalExp > 0 ? `EXP·${totalExp}` : "EXP", a: boardOpen, c: "#32d74b", t: () => { setBoardOpen(v => !v); setAiOpen(false); } },
          { k: "ai",  l: "AI",    a: aiOpen,    c: "#0a84ff", t: () => { setAiOpen(v => !v); setBoardOpen(false); } },
        ].map(b => (
          <button key={b.k} onClick={b.t}
            style={{ padding: "2px 8px", fontSize: 6.5, letterSpacing: 1, fontWeight: 700,
                     background: b.a ? `${b.c}12` : "transparent",
                     border: `1px solid ${b.a ? b.c + "45" : "#151d2e"}`,
                     borderRadius: 3, color: b.a ? b.c : "#3a4558", cursor: "pointer" }}>
            {b.l}
          </button>
        ))}
      </div>

      {/* ── BACKDROP ── */}
      {openTool && (
        <div style={{ position: "absolute", inset: 0, zIndex: 50 }} onClick={() => setOpenTool(null)} />
      )}

      {/* ── MODAL — always in DOM, CSS hidden when closed (state preserved) ── */}
      <div onClick={e => e.stopPropagation()}
        style={{
          position: "absolute", top: 50, bottom: 58,
          left: "50%", transform: "translateX(-50%)",
          width: `min(1020px, calc(100vw - ${rightOpen ? 230 : 24}px))`,
          display: openTool ? "flex" : "none",
          flexDirection: "column", overflow: "hidden",
          background: "rgba(5,7,16,.97)", backdropFilter: "blur(18px)",
          border: "1px solid #111928", borderRadius: 9,
          zIndex: 60, boxShadow: "0 20px 60px rgba(0,0,0,.75)",
        }}>

        {/* Minimal modal header */}
        <div style={{
          display: "flex", alignItems: "center", height: 38,
          padding: "0 12px", gap: 8,
          background: "#03050c", borderBottom: "1px solid #0d1322", flexShrink: 0,
        }}>
          <span style={{ fontSize: 12, color: displayTool.color, lineHeight: 1 }}>{displayTool.icon}</span>
          <span style={{ fontSize: 8, color: displayTool.color, fontWeight: 700, letterSpacing: 1.5 }}>
            {displayTool.label}
          </span>
          <span style={{ fontSize: 6, color: "#2a3345" }}>{displayTool.sub}</span>
          <div style={{ flex: 1 }} />
          {TOOLS.map(t => (
            <button key={t.id} onClick={() => openT(t)} title={t.label}
              style={{
                width: 26, height: 26, borderRadius: 4, fontSize: 11,
                background: openTool?.id === t.id ? `${t.color}18` : "transparent",
                border: `1px solid ${openTool?.id === t.id ? t.color + "45" : "#111928"}`,
                color: openTool?.id === t.id ? t.color : "#2a3345",
                cursor: "pointer",
                display: "flex", alignItems: "center", justifyContent: "center",
                transition: "all .1s",
              }}
              onMouseEnter={e => { if (openTool?.id !== t.id) { e.currentTarget.style.color = t.color + "70"; e.currentTarget.style.borderColor = t.color + "28"; }}}
              onMouseLeave={e => { if (openTool?.id !== t.id) { e.currentTarget.style.color = "#2a3345"; e.currentTarget.style.borderColor = "#111928"; }}}>
              {t.icon}
            </button>
          ))}
          <div style={{ width: 1, height: 16, background: "#111928", margin: "0 2px" }} />
          <button onClick={() => setOpenTool(null)}
            style={{ width: 26, height: 26, borderRadius: 4, background: "transparent",
                     border: "1px solid #111928", color: "#2a3345", fontSize: 13,
                     cursor: "pointer", display: "flex", alignItems: "center", justifyContent: "center" }}>
            ✕
          </button>
        </div>

        {/* Tools — lazily mounted, never unmounted once opened */}
        <div style={{ flex: 1, overflow: "hidden", display: "flex", flexDirection: "column" }}>
          {TOOLS.filter(t => mountedTools.has(t.id)).map(t => (
            <div key={t.id} style={{
              display: openTool?.id === t.id ? "flex" : "none",
              flex: 1, flexDirection: "column", overflow: "hidden",
            }}>
              <t.C />
            </div>
          ))}
        </div>
      </div>

      {/* ── RIGHT PANELS ── */}

      {/* Expediente */}
      {boardOpen && !aiOpen && (
        <div style={{ position: "absolute", top: 42, right: 0, bottom: 54, zIndex: 100 }}>
          <TargetBoard />
        </div>
      )}

      {/* AI Panel */}
      {aiOpen && (
        <div style={{
          position: "absolute", top: 42, right: 0, bottom: 54,
          width: 360, background: "rgba(5,7,16,.97)",
          backdropFilter: "blur(12px)", borderLeft: "1px solid #0d1322",
          zIndex: 100, overflow: "hidden",
        }}>
          <AIPanel onNavigate={id => setOpenTool(TOOLS.find(t => t.id === id))} />
        </div>
      )}

      {/* ── DOCK BAR ── */}
      <div style={{
        position: "absolute", bottom: 0, left: 0, right: 0, height: 54,
        background: "rgba(3,5,12,.94)", backdropFilter: "blur(14px)",
        borderTop: "1px solid #0d1322",
        display: "flex", alignItems: "center", justifyContent: "center",
        gap: 5, padding: "0 16px", zIndex: 200,
      }}>
        {TOOLS.map(t => {
          const active = openTool?.id === t.id;
          return (
            <button key={t.id} onClick={() => openT(t)}
              style={{
                display: "flex", flexDirection: "column", alignItems: "center", gap: 2,
                padding: "4px 14px", minWidth: 62,
                background: active ? `${t.color}14` : "transparent",
                border: `1px solid ${active ? t.color + "50" : "#0d1322"}`,
                borderRadius: 6, color: active ? t.color : "#3a4558",
                cursor: "pointer", transition: "all .12s",
                boxShadow: active ? `0 0 10px ${t.color}18` : "none",
              }}
              onMouseEnter={e => { if (!active) { e.currentTarget.style.color = t.color + "80"; e.currentTarget.style.borderColor = t.color + "25"; }}}
              onMouseLeave={e => { if (!active) { e.currentTarget.style.color = "#3a4558"; e.currentTarget.style.borderColor = "#0d1322"; }}}>
              <span style={{ fontSize: 13, lineHeight: 1 }}>{t.icon}</span>
              <span style={{ fontSize: 5.5, letterSpacing: 1.2, fontWeight: 700 }}>{t.label}</span>
            </button>
          );
        })}

        {activeTarget && (
          <>
            <div style={{ width: 1, height: 26, background: "#0d1322", margin: "0 4px" }} />
            <div style={{ display: "flex", alignItems: "center", gap: 4,
                          padding: "3px 9px", background: "#32d74b06",
                          border: "1px solid #32d74b1a", borderRadius: 5 }}>
              <span style={{ fontSize: 6, color: "#32d74b40" }}>⊙</span>
              <span style={{ fontSize: 7.5, color: "#32d74b",
                              maxWidth: 180, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                {activeTarget}
              </span>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
