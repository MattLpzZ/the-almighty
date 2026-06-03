import { useState, useEffect } from "react";
import AIPanel from "./components/AIPanel.jsx";
import LiveFooter from "./components/LiveFooter.jsx";
import TargetBoard from "./components/TargetBoard.jsx";
import ActiveTargetBar from "./components/ActiveTargetBar.jsx";
import { useWorkspace } from "./context/WorkspaceContext.jsx";

const PAGES = [
  { id: "mission",     icon: "◎",  label: "Mission",      color: "#ff2d55", sub: "Auto Pentest",
    help: "Pipeline completo de pentest automático. Introduce IP o dominio → ejecuta OSINT, enumeración de subdominios, análisis de puertos, web, CVEs y genera un reporte profesional descargable." },
  { id: "netscope",    icon: "⬡",  label: "NetScope",      color: "#32d74b", sub: "Network Intel",
    help: "Scanner de red e inteligencia. Escanea hosts, identifica servicios y versiones, detecta vulnerabilidades y recomienda automáticamente qué herramienta usar para atacar cada servicio." },
  { id: "msf",         icon: "💥", label: "MSF Console",  color: "#ff2d55", sub: "Metasploit",
    help: "Interfaz directa a Metasploit Framework. Busca y ejecuta exploits, gestiona sesiones activas de reverse shell, y lanza listeners para capturar conexiones entrantes." },
  { id: "shells",      icon: "🐚", label: "Shell Manager",color: "#32d74b", sub: "Reverse Shells",
    help: "Monitor de reverse shells entrantes en puertos 4444-4446. Muestra conexiones activas, permite interactuar con sesiones y ejecutar comandos en los sistemas comprometidos." },
  { id: "dirfuzzer",   icon: "📂", label: "Dir Fuzzer",   color: "#0a84ff", sub: "Gobuster",
    help: "Fuerza bruta de rutas y archivos web con Gobuster. Encuentra endpoints ocultos, paneles admin, backups, APIs y archivos de configuración expuestos." },
  { id: "vulnscan",    icon: "🔬", label: "Vuln Scanner", color: "#ff9f0a", sub: "Nikto",
    help: "Escáner de vulnerabilidades web con Nikto. Detecta configuraciones inseguras, versiones vulnerables, headers de seguridad ausentes y archivos sensibles expuestos." },
  { id: "sqli",        icon: "💉", label: "SQLi Tester",  color: "#bf5af2", sub: "SQLMap",
    help: "Testing automático de inyección SQL con SQLMap. Detecta y explota vulnerabilidades SQLi en parámetros de URLs y formularios web. Puede extraer bases de datos completas." },
  { id: "bruteforce",  icon: "🔑", label: "Brute Force",  color: "#ff6b35", sub: "Hydra",
    help: "Ataque de fuerza bruta de credenciales con Hydra. Soporta SSH, FTP, HTTP, MySQL, RDP, Telnet. Usa diccionarios personalizados o la lista integrada de contraseñas comunes." },
  { id: "payloadgen",  icon: "⚡", label: "Payload Gen",  color: "#ffd60a", sub: "msfvenom",
    help: "Generador de payloads con msfvenom. Crea reverse shells, bind shells y stagers para Windows, Linux, Android y más. Genera el comando listo para copiar y ejecutar." },
  { id: "recon",       icon: "🕷", label: "Web Recon",    color: "#0a84ff", sub: "OSINT",
    help: "Reconocimiento web pasivo. Analiza tecnologías, cabeceras HTTP, certificados SSL, fugas de información y estructura del sitio sin interacción directa con el target." },
  { id: "obbuilder",   icon: "⚙",  label: "OB Builder",   color: "#bf5af2", sub: "Config Tool",
    help: "Constructor de configuraciones para OpenBullet y herramientas de testing. Crea configs de login testing para auditoría de sistemas de autenticación." },
  { id: "breachscope", icon: "💧", label: "BreachScope",  color: "#ff2d55", sub: "Leak Intel",
    help: "Buscador de datos filtrados en brechas de seguridad públicas. Busca emails, dominios y usuarios en bases de datos de leaks para identificar credenciales comprometidas." },
  { id: "bincheck",    icon: "💳", label: "BIN Checker",  color: "#bf5af2", sub: "Card Intel",
    help: "Verificador de BINs de tarjetas bancarias. Identifica banco emisor, tipo de tarjeta y país de origen. Útil para auditorías de sistemas de pago en ecommerce." },
  { id: "xss",      icon: "⚡", label: "XSS Tester",    color: "#ff9f0a", sub: "Reflejo/DOM",  help: "Detecta vulnerabilidades XSS reflejadas inyectando payloads en parámetros GET/POST." },
  { id: "ssrf",     icon: "🔁", label: "SSRF / CORS",   color: "#ff6b35", sub: "Server-Side",  help: "Prueba SSRF mandando el servidor contra URLs internas, y detecta CORS mal configurado." },
  { id: "jwt",      icon: "🔐", label: "JWT Analyzer",  color: "#bf5af2", sub: "Token Attack", help: "Decodifica JWTs, prueba algoritmo none y bruteforcea el secret con wordlist." },
  { id: "hash",     icon: "🔓", label: "Hash Cracker",  color: "#0a84ff", sub: "Wordlist",     help: "Identifica tipo de hash y lo crackea contra rockyou u otra wordlist." },
  { id: "encoder",  icon: "🔄", label: "Encoder",       color: "#32d74b", sub: "Encode/Decode",help: "Convierte entre Base64, URL, HTML, Hex, ROT13 y JWT decode." },
  { id: "repeater", icon: "↩",  label: "HTTP Repeater", color: "#ffd60a", sub: "Request",      help: "Envía requests HTTP con control total de método, headers y body. Mini Burp Repeater." },
  { id: "apifuzz",  icon: "🕸",  label: "API Fuzzer",   color: "#ff2d55", sub: "Endpoints",    help: "Enumera endpoints REST probando paths comunes, detecta 200/403/500 responses." },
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
