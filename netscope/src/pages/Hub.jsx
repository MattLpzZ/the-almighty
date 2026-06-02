import { useState } from "react";

const TOOLS = [
  {
    id: "netscope",
    name: "NetScope",
    sub: "Network Intelligence",
    icon: "⬡",
    color: "#32d74b",
    grad: "linear-gradient(135deg,#32d74b18,#0a84ff0a)",
    border: "#32d74b",
    tags: ["IP Scanner", "Globe Map", "CVE Detector", "Batch Scan"],
    desc: "Escáner de IPs con mapa mundial interactivo. OS fingerprinting, detección de CVEs en tiempo real, escaneo masivo de hosts.",
    status: "active",
  },
  {
    id: "recon",
    name: "Web Recon",
    sub: "OSINT Scraper",
    icon: "🕷",
    color: "#0a84ff",
    grad: "linear-gradient(135deg,#0a84ff18,#bf5af20a)",
    border: "#0a84ff",
    tags: ["Subdomain Hunt", "Deep Crawl", "File Hunter", "Email Harvest"],
    desc: "Reconocimiento web completo. Subdominios via crt.sh, crawl recursivo, detección de archivos expuestos y búsqueda de patrones.",
    status: "active",
  },
  {
    id: "obbuilder",
    name: "Config Builder",
    sub: "OpenBullet / SilverBullet",
    icon: "⚙",
    color: "#bf5af2",
    grad: "linear-gradient(135deg,#bf5af218,#ff6b350a)",
    border: "#bf5af2",
    tags: ["HTTP Requests", "Keycheck", "Data Capture", "Export .svb"],
    desc: "Editor visual para configs de OpenBullet/SilverBullet. Define requests, keychecks y capturas. Exporta .svb listo para usar.",
    status: "active",
  },
  {
    id: "breachscope",
    name: "BreachScope",
    sub: "Leak Intelligence",
    icon: "💧",
    color: "#ff2d55",
    grad: "linear-gradient(135deg,#ff2d5518,#ff6b350a)",
    border: "#ff2d55",
    tags: ["HIBP Database", "600+ Brechas", "GitHub Leaks", "Real-Time"],
    desc: "Rastreador de filtraciones en tiempo real. Carga toda la base de datos HIBP, detecta nuevas brechas desde tu última visita y busca secretos expuestos en GitHub.",
    status: "active",
  },
  {
    id: "bincheck",
    name: "BIN Checker",
    sub: "Card Intelligence",
    icon: "💳",
    color: "#bf5af2",
    grad: "linear-gradient(135deg,#bf5af218,#0a84ff0a)",
    border: "#bf5af2",
    tags: ["5,800+ BINs", "Luhn Validator", "Batch Check", "39 Gateways"],
    desc: "Base de datos de 5,805 BINs/IINs con lookup por prefijo. Identifica scheme, tipo, banco y país de emisión. Validador Luhn, batch checker y referencia de gateways de pago.",
    status: "active",
  },
];

function ToolCard({ tool, onLaunch }) {
  const [hover, setHover] = useState(false);
  return (
    <div
      onMouseEnter={() => setHover(true)}
      onMouseLeave={() => setHover(false)}
      style={{
        background: hover ? tool.grad : "#080c14",
        border: `1px solid ${hover ? tool.border + "66" : "#12182a"}`,
        borderRadius: 14,
        padding: 24,
        display: "flex",
        flexDirection: "column",
        gap: 14,
        cursor: "pointer",
        transition: "all .18s ease",
        transform: hover ? "translateY(-3px)" : "none",
        boxShadow: hover ? `0 8px 32px ${tool.color}18` : "none",
        position: "relative",
        overflow: "hidden",
      }}
      onClick={() => onLaunch(tool.id)}
    >
      {/* Glow accent */}
      <div style={{ position: "absolute", top: 0, left: 0, right: 0, height: 2, background: `linear-gradient(90deg,transparent,${tool.color}66,transparent)`, opacity: hover ? 1 : 0, transition: "opacity .2s" }} />

      {/* Header */}
      <div style={{ display: "flex", alignItems: "flex-start", justifyContent: "space-between" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
          <div style={{ width: 44, height: 44, borderRadius: 10, background: `${tool.color}12`, border: `1px solid ${tool.color}30`, display: "flex", alignItems: "center", justifyContent: "center", fontSize: 22 }}>
            {tool.icon}
          </div>
          <div>
            <div style={{ fontFamily: "'Orbitron'", fontSize: 18, fontWeight: 800, color: hover ? tool.color : "#e5e5e7", letterSpacing: 2, transition: "color .15s" }}>{tool.name}</div>
            <div style={{ fontSize: 9, color: "#4a5568", letterSpacing: 1, marginTop: 2 }}>{tool.sub}</div>
          </div>
        </div>
        <span style={{ fontSize: 7, padding: "2px 8px", borderRadius: 10, background: "#32d74b15", color: "#32d74b", fontWeight: 700, letterSpacing: 1, border: "1px solid #32d74b30" }}>
          ACTIVE
        </span>
      </div>

      {/* Description */}
      <p style={{ fontSize: 11, color: "#8e8e93", lineHeight: 1.7, margin: 0, fontFamily: "'IBM Plex Mono'" }}>{tool.desc}</p>

      {/* Tags */}
      <div style={{ display: "flex", flexWrap: "wrap", gap: 4 }}>
        {tool.tags.map(t => (
          <span key={t} style={{ fontSize: 8, padding: "2px 7px", borderRadius: 4, background: `${tool.color}10`, color: tool.color, border: `1px solid ${tool.color}25`, letterSpacing: 0.5 }}>{t}</span>
        ))}
      </div>

      {/* Launch button */}
      <div style={{ display: "flex", justifyContent: "flex-end" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 10, color: hover ? tool.color : "#3a4555", fontFamily: "monospace", fontWeight: 700, transition: "color .15s", letterSpacing: 1 }}>
          LAUNCH {hover ? "→" : "·"}
        </div>
      </div>
    </div>
  );
}

export default function Hub({ onNavigate }) {
  const [clock] = useState(new Date());

  return (
    <div style={{ background: "#060810", minHeight: "100vh", display: "flex", flexDirection: "column", fontFamily: "'IBM Plex Mono','JetBrains Mono',monospace", position: "relative", overflow: "hidden" }}>
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@300;400;500;600;700&family=Orbitron:wght@400;500;600;700;800;900&display=swap');
        @keyframes scanH{from{transform:translateX(-100%)}to{transform:translateX(200%)}}
        @keyframes pulse{0%,100%{opacity:.4}50%{opacity:1}}
        *{box-sizing:border-box;margin:0;padding:0}
        ::-webkit-scrollbar{width:3px}::-webkit-scrollbar-track{background:#060810}::-webkit-scrollbar-thumb{background:#1a2235;border-radius:2px}
        button{transition:all .12s ease;font-family:inherit}
      `}</style>

      {/* Animated scan lines */}
      <div style={{ position: "fixed", inset: 0, pointerEvents: "none", zIndex: 0 }}>
        <div style={{ position: "absolute", top: "20%", left: 0, right: 0, height: 1, background: "linear-gradient(90deg,transparent,#32d74b0a,transparent)", animation: "scanH 8s linear infinite" }} />
        <div style={{ position: "absolute", top: "60%", left: 0, right: 0, height: 1, background: "linear-gradient(90deg,transparent,#0a84ff0a,transparent)", animation: "scanH 12s linear infinite 4s" }} />
        {/* Grid overlay */}
        <div style={{ position: "absolute", inset: 0, backgroundImage: "linear-gradient(#12182a 1px,transparent 1px),linear-gradient(90deg,#12182a 1px,transparent 1px)", backgroundSize: "40px 40px", opacity: 0.3 }} />
      </div>

      {/* Content */}
      <div style={{ position: "relative", zIndex: 1, flex: 1, display: "flex", flexDirection: "column", maxWidth: 1100, margin: "0 auto", width: "100%", padding: "0 24px" }}>

        {/* Header */}
        <header style={{ padding: "40px 0 32px", display: "flex", alignItems: "center", justifyContent: "space-between", borderBottom: "1px solid #0e1424" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 14 }}>
            <div style={{ width: 40, height: 40, borderRadius: 10, background: "linear-gradient(135deg,#32d74b22,#0a84ff22)", border: "1px solid #32d74b33", display: "flex", alignItems: "center", justifyContent: "center", fontSize: 20 }}>⬡</div>
            <div>
              <h1 style={{ fontFamily: "'Orbitron'", fontSize: 26, fontWeight: 900, color: "#e5e5e7", letterSpacing: 4, lineHeight: 1 }}>
                NET<span style={{ color: "#32d74b" }}>SCOPE</span>
                <span style={{ fontSize: 10, color: "#32d74b", background: "#32d74b15", padding: "2px 7px", borderRadius: 4, marginLeft: 10, letterSpacing: 2, verticalAlign: "middle" }}>SUITE</span>
              </h1>
              <div style={{ fontSize: 9, color: "#3a4555", letterSpacing: 2, marginTop: 4 }}>SECURITY & INTELLIGENCE TOOLKIT</div>
            </div>
          </div>
          <div style={{ textAlign: "right" }}>
            <div style={{ fontSize: 10, color: "#4a5568", fontVariantNumeric: "tabular-nums" }}>{new Date().toLocaleDateString("es", { weekday: "long", year: "numeric", month: "long", day: "numeric" })}</div>
            <div style={{ display: "flex", alignItems: "center", gap: 6, marginTop: 4, justifyContent: "flex-end" }}>
              <span style={{ width: 6, height: 6, borderRadius: "50%", background: "#32d74b", animation: "pulse 2s infinite" }} />
              <span style={{ fontSize: 8, color: "#32d74b", letterSpacing: 1 }}>ALL SYSTEMS OPERATIONAL</span>
            </div>
          </div>
        </header>

        {/* Subtitle */}
        <div style={{ padding: "32px 0 24px" }}>
          <div style={{ fontSize: 9, color: "#3a4555", letterSpacing: 3, marginBottom: 8 }}>SELECT TOOL</div>
          <h2 style={{ fontFamily: "'Orbitron'", fontSize: 20, fontWeight: 700, color: "#e5e5e7", letterSpacing: 1, marginBottom: 6 }}>Intelligence Tools</h2>
          <p style={{ fontSize: 10, color: "#4a5568", lineHeight: 1.8, maxWidth: 500 }}>
            Plataforma multi-herramienta para análisis de redes, reconocimiento OSINT y testing de configuraciones HTTP.
          </p>
        </div>

        {/* Tool grid */}
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill,minmax(320px,1fr))", gap: 16, paddingBottom: 40 }}>
          {TOOLS.map(t => <ToolCard key={t.id} tool={t} onLaunch={onNavigate} />)}
        </div>

        {/* Footer */}
        <footer style={{ borderTop: "1px solid #0e1424", padding: "16px 0", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <div style={{ fontSize: 8, color: "#2a3345" }}>For authorized security testing only.</div>
          <div style={{ fontSize: 8, color: "#2a3345", letterSpacing: 1 }}>v2.1 • soymattlpzz</div>
        </footer>
      </div>
    </div>
  );
}
