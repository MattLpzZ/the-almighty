import { useState, useEffect } from "react";
import AIPanel from "./components/AIPanel.jsx";
import LiveFooter from "./components/LiveFooter.jsx";
import TargetBoard from "./components/TargetBoard.jsx";
import ActiveTargetBar from "./components/ActiveTargetBar.jsx";
import { useWorkspace } from "./context/WorkspaceContext.jsx";

const PAGES = [
  { id: "profiler", icon: "⊙", label: "Target Profiler", color: "#32d74b", sub: "Domain Intel",
    help: "Ingresa un dominio y obtén el expediente completo: tech stack, pasarelas de pago detectadas y CVEs activos para las tecnologías. Punto de partida del workflow." },
  { id: "mission",  icon: "◎", label: "Mission",          color: "#ff2d55", sub: "OSINT Pipeline",
    help: "Pipeline completo: IP o dominio → OSINT, subdominios, puertos, CVEs, kill chain y reporte profesional descargable." },
  { id: "netscope", icon: "⬡", label: "NetScope",          color: "#4a5568", sub: "Network Intel",
    help: "Mapa de red interactivo. Escanea hosts, identifica servicios, detecta CVEs activos y muestra ubicación geográfica en mapa mundial." },
  { id: "leads",    icon: "◈", label: "Lead Hunter",       color: "#0a84ff", sub: "CVE → Prospectos",
    help: "Monitorea CVEs recientes, detecta qué tecnología afectan y busca empresas que la usan. Convierte vulnerabilidades en oportunidades de negocio." },
  { id: "payment",  icon: "⬡", label: "Payment Checker",  color: "#ff9f0a", sub: "Gateway Audit",
    help: "Audita la seguridad del checkout de un ecommerce: rate limiting, webhook spoofing, price tampering, archivos expuestos y card testing detection." },
  { id: "pitch",    icon: "◑", label: "Pitch Generator",  color: "#bf5af2", sub: "Propuesta Cliente",
    help: "Genera propuesta profesional a partir de los hallazgos. Explica el riesgo en lenguaje de negocio y presenta tu servicio como solución." },
  { id: "bincheck", icon: "💳", label: "BIN Checker",      color: "#ffd60a", sub: "Card Intel + Gen",
    help: "Lookup de BINs bancarios + generador de números Luhn-válidos para testear rate limiting y bot detection en pasarelas de pago." },
  { id: "repeater", icon: "↩", label: "HTTP Repeater",    color: "#3a4555", sub: "Manual Testing",
    help: "Envía requests HTTP con control total de método, headers y body. Útil para testear manualmente el flujo de checkout y APIs de pago." },
];

function NavItem({ page, active, expanded, onClick }) {
  const [hover,    setHover]    = useState(false);
  const [showHelp, setShowHelp] = useState(false);

  return (
    <div style={{ position: "relative" }}
         onMouseLeave={() => { setHover(false); setShowHelp(false); }}>
      <button
        onClick={onClick}
        onMouseEnter={() => setHover(true)}
        style={{
          display: "flex", alignItems: "center", gap: 12,
          padding: expanded ? "9px 16px" : "9px 13px",
          background: active ? `${page.color}10` : hover ? "#0c1020" : "transparent",
          border: "none",
          borderLeft: `2px solid ${active ? page.color : "transparent"}`,
          cursor: "pointer",
          color: active ? page.color : hover ? "#8e8e93" : "#4a5568",
          transition: "all .1s",
          width: "100%", textAlign: "left",
          overflow: "hidden",
        }}
      >
        <span style={{ fontSize: 16, minWidth: 20, textAlign: "center" }}>{page.icon}</span>
        {expanded && (
          <div style={{ flex: 1, overflow: "hidden" }}>
            <div style={{ fontSize: 10, fontWeight: 700, letterSpacing: 0.8, whiteSpace: "nowrap" }}>{page.label}</div>
            <div style={{ fontSize: 7, color: active ? `${page.color}70` : "#2a3345", letterSpacing: 0.5, marginTop: 1 }}>{page.sub}</div>
          </div>
        )}
        {expanded && page.help && (
          <button
            onClick={e => { e.stopPropagation(); setShowHelp(v => !v); }}
            style={{
              width: 14, height: 14, borderRadius: "50%", flexShrink: 0,
              background: showHelp ? `${page.color}30` : "transparent",
              border: `1px solid ${showHelp ? page.color : "#1a2235"}`,
              color: showHelp ? page.color : "#2a3345",
              fontSize: 7, fontWeight: 700, cursor: "pointer",
              display: "flex", alignItems: "center", justifyContent: "center",
              lineHeight: 1,
            }}
          >?</button>
        )}
      </button>

      {showHelp && expanded && (
        <div style={{
          position: "absolute", left: 198, top: 0, zIndex: 500,
          width: 220, background: "#04060d",
          border: `1px solid ${page.color}33`,
          borderRadius: 6, padding: "10px 12px",
          boxShadow: `0 4px 20px #00000080, 0 0 0 1px ${page.color}11`,
        }}>
          <div style={{ fontSize: 8, color: page.color, fontWeight: 700,
                        letterSpacing: 1.5, marginBottom: 6 }}>
            {page.icon} {page.label.toUpperCase()}
          </div>
          <div style={{ fontSize: 8, color: "#6a7585", lineHeight: 1.6 }}>
            {page.help}
          </div>
        </div>
      )}
    </div>
  );
}

function CoreStatus({ expanded }) {
  const [status, setStatus] = useState("checking");

  useEffect(() => {
    fetch("http://localhost:7860/api/models")
      .then(r => r.ok ? setStatus("online") : setStatus("error"))
      .catch(() => setStatus("offline"));

    const t = setInterval(() => {
      fetch("http://localhost:7860/api/models")
        .then(r => setStatus(r.ok ? "online" : "error"))
        .catch(() => setStatus("offline"));
    }, 30000);
    return () => clearInterval(t);
  }, []);

  const color = { online: "#32d74b", checking: "#ffd60a", offline: "#ff2d55", error: "#ff6b35" }[status];
  const label = { online: "AI ONLINE", checking: "CONECTANDO", offline: "AI OFFLINE", error: "AI ERROR" }[status];

  return (
    <div style={{ display: "flex", alignItems: "center", gap: 8, overflow: "hidden" }}>
      <span style={{ width: 6, height: 6, minWidth: 6, borderRadius: "50%", background: color, boxShadow: status === "online" ? `0 0 6px ${color}80` : "none", flexShrink: 0 }} />
      {expanded && <span style={{ fontSize: 7, color, letterSpacing: 1, whiteSpace: "nowrap" }}>{label}</span>}
    </div>
  );
}

const SIDEBAR_STATES = ["expanded", "icons", "hidden"];

export default function OSShell({ page, onNavigate, children }) {
  const [sidebarState, setSidebarState] = useState("expanded");
  const [aiOpen,       setAiOpen]       = useState(false);
  const [aiStatus,     setAiStatus]     = useState("checking");
  const [vaultDocs,    setVaultDocs]    = useState(0);
  const { boardOpen } = useWorkspace();

  useEffect(() => {
    const check = () => fetch("http://localhost:7860/api/models")
      .then(r => setAiStatus(r.ok ? "online" : "error"))
      .catch(() => setAiStatus("offline"));
    check();
    const t = setInterval(check, 30000);
    return () => clearInterval(t);
  }, []);

  useEffect(() => {
    const fetchDocs = () => fetch("http://localhost:7860/api/vault/stats")
      .then(r => r.ok ? r.json() : null)
      .then(d => { if (d) setVaultDocs(d.docs || 0); })
      .catch(() => {});
    fetchDocs();
    const t = setInterval(fetchDocs, 60000);
    return () => clearInterval(t);
  }, []);

  const cycleSidebar = () => setSidebarState(s => {
    const i = SIDEBAR_STATES.indexOf(s);
    return SIDEBAR_STATES[(i + 1) % SIDEBAR_STATES.length];
  });

  const expanded = sidebarState === "expanded";
  const hidden   = sidebarState === "hidden";

  return (
    <div style={{ display: "flex", height: "100vh", background: "#060810", overflow: "hidden", fontFamily: "'IBM Plex Mono','JetBrains Mono',monospace" }}>
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@300;400;500;600;700&family=Orbitron:wght@400;500;600;700;800;900&display=swap');
        *{box-sizing:border-box;margin:0;padding:0}
        ::-webkit-scrollbar{width:3px;height:3px}
        ::-webkit-scrollbar-track{background:#060810}
        ::-webkit-scrollbar-thumb{background:#1a2235;border-radius:2px}
        button{font-family:inherit}
        @keyframes shellPulse{0%,100%{opacity:.4}50%{opacity:1}} @keyframes fpulse{0%,100%{opacity:.3}50%{opacity:1}}
      `}</style>

      {/* FLOATING toggle when sidebar hidden */}
      {hidden && (
        <button
          onClick={cycleSidebar}
          title="Mostrar sidebar"
          style={{ position: "fixed", left: 8, top: 12, zIndex: 200, width: 32, height: 32, borderRadius: 8, background: "#04060d", border: "1px solid #32d74b40", color: "#32d74b", fontSize: 14, cursor: "pointer", display: "flex", alignItems: "center", justifyContent: "center" }}
        >⬡</button>
      )}

      {/* LEFT SIDEBAR */}
      <aside style={{
        width: hidden ? 0 : expanded ? 196 : 52,
        minWidth: hidden ? 0 : expanded ? 196 : 52,
        flexShrink: 0,
        transition: "width .18s ease, min-width .18s ease",
        background: "#04060d",
        borderRight: "1px solid #0b0f1a",
        display: "flex", flexDirection: "column",
        overflow: "hidden", zIndex: 10,
      }}>
        {/* Logo / collapse toggle */}
        <button
          onClick={cycleSidebar}
          style={{
            display: "flex", alignItems: "center", gap: 10,
            padding: expanded ? "15px 16px 13px" : "15px 12px 13px",
            borderBottom: "1px solid #0b0f1a",
            background: "transparent", border: "none",
            borderBottom: "1px solid #0b0f1a",
            cursor: "pointer", width: "100%", textAlign: "left",
          }}
        >
          <div style={{ width: 28, height: 28, minWidth: 28, borderRadius: 7, background: "linear-gradient(135deg,#32d74b22,#0a84ff22)", border: "1px solid #32d74b35", display: "flex", alignItems: "center", justifyContent: "center", fontSize: 14, flexShrink: 0 }}>⬡</div>
          {expanded && (
            <div>
              <div style={{ fontFamily: "'Orbitron'", fontSize: 12, fontWeight: 900, color: "#e5e5e7", letterSpacing: 2, whiteSpace: "nowrap" }}>
                H4CK<span style={{ color: "#32d74b" }}>OS</span>
              </div>
              <div style={{ fontSize: 7, color: "#2a3345", letterSpacing: 1, marginTop: 2 }}>CYBER PLATFORM v2</div>
            </div>
          )}
        </button>

        {/* Nav tools */}
        <nav style={{ flex: 1, padding: "6px 0", display: "flex", flexDirection: "column", gap: 1 }}>
          {PAGES.map(p => (
            <NavItem key={p.id} page={p} active={page === p.id} expanded={expanded} onClick={() => onNavigate(p.id)} />
          ))}
        </nav>

        {/* AI Chat toggle in sidebar */}
        <div style={{ borderTop: "1px solid #0b0f1a", padding: "5px 0" }}>
          <button
            onClick={() => setAiOpen(v => !v)}
            style={{
              display: "flex", alignItems: "center", gap: 12,
              padding: expanded ? "9px 16px" : "9px 13px",
              background: aiOpen ? "#32d74b12" : "transparent",
              border: "none",
              borderLeft: `2px solid ${aiOpen ? "#32d74b" : "transparent"}`,
              cursor: "pointer",
              color: aiOpen ? "#32d74b" : "#4a5568",
              width: "100%", textAlign: "left",
              transition: "all .1s",
            }}
          >
            <span style={{ fontSize: 14, minWidth: 20, textAlign: "center" }}>🤖</span>
            {expanded && (
              <div>
                <div style={{ fontSize: 10, fontWeight: 700, letterSpacing: 0.8, color: aiOpen ? "#32d74b" : "#8e8e93" }}>H4CK AI</div>
                <div style={{ fontSize: 7, color: aiOpen ? "#32d74b60" : "#2a3345", letterSpacing: 0.5, marginTop: 1 }}>IA Personal</div>
              </div>
            )}
          </button>
        </div>

        {/* Core status */}
        <div style={{ padding: expanded ? "10px 16px" : "10px 14px", borderTop: "1px solid #0b0f1a" }}>
          <CoreStatus expanded={expanded} />
        </div>
      </aside>

      {/* MAIN + FOOTER */}
      <div style={{ flex: 1, overflow: "hidden", display: "flex", flexDirection: "column" }}>
        <main style={{ flex: 1, overflow: "hidden", position: "relative", display: "flex", flexDirection: "column" }}>
          <ActiveTargetBar />
          {children}
        </main>
        <LiveFooter page={page} onNavigate={onNavigate} aiStatus={aiStatus} vaultDocs={vaultDocs} />
      </div>

      {/* TARGET BOARD */}
      <TargetBoard />

      {/* RIGHT AI PANEL */}
      <aside style={{
        width: aiOpen ? 360 : 0,
        minWidth: aiOpen ? 360 : 0,
        flexShrink: 0,
        transition: "width .2s ease, min-width .2s ease",
        overflow: "hidden",
        borderLeft: aiOpen ? "1px solid #0b0f1a" : "none",
        background: "#060810",
        zIndex: 50,
      }}>
        {aiOpen && <AIPanel onNavigate={onNavigate} />}
      </aside>
    </div>
  );
}
