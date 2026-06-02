import { useState, useEffect } from "react";
import WebRecon from "../components/WebRecon.jsx";

export default function WebReconPage({ onBack }) {
  const [agentMode, setAgentMode] = useState(false);
  const [agentStep, setAgentStep] = useState("");

  useEffect(() => {
    const handler = (e) => {
      if (e.detail?.tool === "recon") {
        setAgentMode(true);
        if (e.detail.goal) setAgentStep(e.detail.goal);
      }
    };
    window.addEventListener("h4ck:cmd", handler);
    return () => window.removeEventListener("h4ck:cmd", handler);
  }, []);

  return (
    <div style={{ background: "#060810", height: "100vh", display: "flex", flexDirection: "column", fontFamily: "'IBM Plex Mono','JetBrains Mono',monospace", color: "#c8ccd4" }}>
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@300;400;500;600;700&family=Orbitron:wght@400;500;600;700;800;900&display=swap');
        @keyframes blink{50%{opacity:0}}@keyframes fadeIn{from{opacity:0;transform:translateY(4px)}to{opacity:1;transform:translateY(0)}}
        @keyframes pulse{0%,100%{box-shadow:0 0 4px #0a84ff}50%{box-shadow:0 0 10px #0a84ff,0 0 20px #0a84ff44}}
        *{box-sizing:border-box;margin:0;padding:0}
        ::-webkit-scrollbar{width:3px}::-webkit-scrollbar-track{background:#060810}::-webkit-scrollbar-thumb{background:#1a2235;border-radius:2px}
        button{transition:all .12s ease;font-family:inherit}button:hover{filter:brightness(1.15)}input:focus,textarea:focus{outline:none}a:hover{opacity:.8}
      `}</style>

      {/* Top bar */}
      <header style={{ background: "linear-gradient(180deg,#0a0e18,#080c14)", borderBottom: "1px solid #12182a", padding: "6px 16px", display: "flex", alignItems: "center", gap: 14, flexShrink: 0 }}>
        <button onClick={onBack}
          style={{ display: "flex", alignItems: "center", gap: 6, background: "transparent", border: "1px solid #1a2540", borderRadius: 6, padding: "4px 10px", color: "#4a5568", fontSize: 9, cursor: "pointer", fontFamily: "monospace", letterSpacing: 1 }}>
          ← HUB
        </button>
        <div style={{ width: 1, height: 18, background: "#12182a" }} />
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <span style={{ fontSize: 16 }}>🕷</span>
          <h1 style={{ fontFamily: "'Orbitron'", fontSize: 15, fontWeight: 900, color: "#e5e5e7", letterSpacing: 3 }}>
            WEB<span style={{ color: "#0a84ff" }}>RECON</span>
          </h1>
          <span style={{ fontSize: 7, color: "#0a84ff", background: "#0a84ff15", padding: "2px 6px", borderRadius: 3, letterSpacing: 1, fontWeight: 600 }}>OSINT</span>
          {agentMode && (
            <div style={{ display: "flex", alignItems: "center", gap: 6, background: "#0a84ff18", border: "1px solid #0a84ff40", borderRadius: 6, padding: "3px 10px" }}>
              <span style={{ width: 6, height: 6, borderRadius: "50%", background: "#0a84ff", animation: "pulse 1s infinite" }} />
              <span style={{ fontSize: 8, color: "#0a84ff", fontWeight: 700, letterSpacing: 1 }}>AGENTE</span>
              {agentStep && <span style={{ fontSize: 7, color: "#0a84ff99", maxWidth: 180, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{agentStep}</span>}
            </div>
          )}
        </div>
      </header>

      {/* Main content — WebRecon fills all remaining height */}
      <div style={{ flex: 1, overflow: "hidden", padding: 12 }}>
        <WebRecon />
      </div>
    </div>
  );
}
