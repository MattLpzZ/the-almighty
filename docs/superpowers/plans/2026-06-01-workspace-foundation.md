# H4CK-OS Workspace Foundation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Convertir H4CK-OS en un workspace multi-herramienta real: WorkspaceContext compartido, LiveFooter con taskbar + live feed, todas las herramientas corriendo en background (display:none no unmount), 7 nuevas entradas en el sidebar, y vault learning sin restricciones en el prompt de la IA.

**Architecture:** React Context global (WorkspaceContext) envuelve toda la app y expone target activo, eventos, sesiones y loot. App.jsx renderiza TODOS los paneles simultáneamente con display:none/block para mantener estado vivo. OSShell añade LiveFooter fijo de 52px al fondo.

**Tech Stack:** React 18, inline styles, FastAPI (server.py), IBM Plex Mono.

---

## File Map

| Archivo | Op | Responsabilidad |
|---------|----|-----------------|
| `netscope/src/context/WorkspaceContext.jsx` | Create | Estado global compartido: target, eventos, sesiones, loot, recomendaciones |
| `netscope/src/components/LiveFooter.jsx` | Create | Footer 52px: taskbar tools + live feed + status AI/vault |
| `netscope/src/OSShell.jsx` | Modify | Importar LiveFooter, añadir footer al layout, pasar props |
| `netscope/src/App.jsx` | Modify | WorkspaceProvider + render todos los paneles + PAGES actualizado |
| `netscope/src/pages/MSFConsole.jsx` | Create | Stub "próximamente" — placeholder para que App.jsx compile |
| `netscope/src/pages/ShellManager.jsx` | Create | Stub |
| `netscope/src/pages/DirFuzzer.jsx` | Create | Stub |
| `netscope/src/pages/VulnScanner.jsx` | Create | Stub |
| `netscope/src/pages/SQLiTester.jsx` | Create | Stub |
| `netscope/src/pages/BruteForce.jsx` | Create | Stub |
| `netscope/src/pages/PayloadGen.jsx` | Create | Stub |
| `core/server.py` | Modify | Vault learning en DEFAULT_RULES + endpoint GET /api/vault/stats |

---

## Task 1: WorkspaceContext

**Files:**
- Create: `c:\Users\MattLpzZ\Downloads\REPOSITORIOS\H4CK-OS\netscope\src\context\WorkspaceContext.jsx`

- [ ] **Step 1: Crear el directorio y el archivo**

```jsx
import { createContext, useContext, useState, useCallback } from "react";

const WorkspaceContext = createContext(null);

export function WorkspaceProvider({ children, onNavigate }) {
  const [activeTarget,    setActiveTargetState] = useState("");
  const [targets,         setTargets]           = useState([]);
  const [sessions,        setSessions]          = useState([]);
  const [loot,            setLoot]              = useState([]);
  const [events,          setEvents]            = useState([]);
  const [recommendations, setRecommendations]   = useState([]);
  const [activeTools,     setActiveToolsState]  = useState({});

  const addEvent = useCallback((tool, msg, type = "info") => {
    const ev = {
      time: new Date().toLocaleTimeString("es", { hour: "2-digit", minute: "2-digit", second: "2-digit" }),
      tool, msg, type,
    };
    setEvents(prev => [...prev.slice(-49), ev]);
  }, []);

  const setActiveTarget = useCallback((t) => {
    setActiveTargetState(t);
    if (t) setTargets(prev => prev.includes(t) ? prev : [...prev, t]);
    addEvent("WORKSPACE", `Target activo: ${t}`, "target");
  }, [addEvent]);

  const addTarget = useCallback((t) => {
    setTargets(prev => prev.includes(t) ? prev : [...prev, t]);
  }, []);

  const addSession = useCallback((s) => {
    setSessions(prev => [...prev, { ...s, id: Date.now() }]);
    addEvent("SHELL", `Nueva sesión: ${s.host || s.type || "unknown"}`, "session");
  }, [addEvent]);

  const addLoot = useCallback((item) => {
    setLoot(prev => [...prev, { ...item, id: Date.now() }]);
    addEvent("LOOT", `Capturado: ${item.type} — ${(item.value || "").slice(0, 40)}`, "loot");
  }, [addEvent]);

  const setToolActive = useCallback((toolId, active) => {
    setActiveToolsState(prev => ({ ...prev, [toolId]: active }));
  }, []);

  const launchTool = useCallback((toolId, target) => {
    if (target) setActiveTarget(target);
    onNavigate(toolId);
  }, [onNavigate, setActiveTarget]);

  return (
    <WorkspaceContext.Provider value={{
      activeTarget, targets, sessions, loot, events, recommendations, activeTools: activeToolsState,
      setActiveTarget, addTarget, addEvent, addSession, addLoot,
      setRecommendations, setToolActive, launchTool,
    }}>
      {children}
    </WorkspaceContext.Provider>
  );
}

export function useWorkspace() {
  const ctx = useContext(WorkspaceContext);
  if (!ctx) throw new Error("useWorkspace must be inside WorkspaceProvider");
  return ctx;
}
```

**Nota:** `activeTools: activeToolsState` en el value — renombrar la variable interna para evitar conflicto:

```jsx
// Cambia la declaración de:
const [activeTools, setActiveToolsState] = useState({});
// A:
const [activeToolsMap, setActiveToolsMap] = useState({});

// Y en setToolActive:
const setToolActive = useCallback((toolId, active) => {
  setActiveToolsMap(prev => ({ ...prev, [toolId]: active }));
}, []);

// Y en el Provider value:
activeTools: activeToolsMap,
```

El archivo final completo y correcto:

```jsx
import { createContext, useContext, useState, useCallback } from "react";

const WorkspaceContext = createContext(null);

export function WorkspaceProvider({ children, onNavigate }) {
  const [activeTarget,    setActiveTargetState] = useState("");
  const [targets,         setTargets]           = useState([]);
  const [sessions,        setSessions]          = useState([]);
  const [loot,            setLoot]              = useState([]);
  const [events,          setEvents]            = useState([]);
  const [recommendations, setRecommendations]   = useState([]);
  const [activeToolsMap,  setActiveToolsMap]    = useState({});

  const addEvent = useCallback((tool, msg, type = "info") => {
    const ev = {
      time: new Date().toLocaleTimeString("es", { hour: "2-digit", minute: "2-digit", second: "2-digit" }),
      tool, msg, type,
    };
    setEvents(prev => [...prev.slice(-49), ev]);
  }, []);

  const setActiveTarget = useCallback((t) => {
    setActiveTargetState(t);
    if (t) setTargets(prev => prev.includes(t) ? prev : [...prev, t]);
    addEvent("WORKSPACE", `Target activo: ${t}`, "target");
  }, [addEvent]);

  const addTarget = useCallback((t) => {
    setTargets(prev => prev.includes(t) ? prev : [...prev, t]);
  }, []);

  const addSession = useCallback((s) => {
    setSessions(prev => [...prev, { ...s, id: Date.now() }]);
    addEvent("SHELL", `Nueva sesión: ${s.host || s.type || "unknown"}`, "session");
  }, [addEvent]);

  const addLoot = useCallback((item) => {
    setLoot(prev => [...prev, { ...item, id: Date.now() }]);
    addEvent("LOOT", `Capturado: ${item.type} — ${(item.value || "").slice(0, 40)}`, "loot");
  }, [addEvent]);

  const setToolActive = useCallback((toolId, active) => {
    setActiveToolsMap(prev => ({ ...prev, [toolId]: active }));
  }, []);

  const launchTool = useCallback((toolId, target) => {
    if (target) setActiveTarget(target);
    onNavigate(toolId);
  }, [onNavigate, setActiveTarget]);

  return (
    <WorkspaceContext.Provider value={{
      activeTarget, targets, sessions, loot, events, recommendations,
      activeTools: activeToolsMap,
      setActiveTarget, addTarget, addEvent, addSession, addLoot,
      setRecommendations, setToolActive, launchTool,
    }}>
      {children}
    </WorkspaceContext.Provider>
  );
}

export function useWorkspace() {
  const ctx = useContext(WorkspaceContext);
  if (!ctx) throw new Error("useWorkspace must be inside WorkspaceProvider");
  return ctx;
}
```

- [ ] **Step 2: Verificar que el archivo existe**

```
dir "c:\Users\MattLpzZ\Downloads\REPOSITORIOS\H4CK-OS\netscope\src\context\WorkspaceContext.jsx"
```
Expected: archivo listado.

---

## Task 2: Stub pages para los 7 nuevos tools

**Files:**
- Create: `c:\Users\MattLpzZ\Downloads\REPOSITORIOS\H4CK-OS\netscope\src\pages\MSFConsole.jsx`
- Create: `c:\Users\MattLpzZ\Downloads\REPOSITORIOS\H4CK-OS\netscope\src\pages\ShellManager.jsx`
- Create: `c:\Users\MattLpzZ\Downloads\REPOSITORIOS\H4CK-OS\netscope\src\pages\DirFuzzer.jsx`
- Create: `c:\Users\MattLpzZ\Downloads\REPOSITORIOS\H4CK-OS\netscope\src\pages\VulnScanner.jsx`
- Create: `c:\Users\MattLpzZ\Downloads\REPOSITORIOS\H4CK-OS\netscope\src\pages\SQLiTester.jsx`
- Create: `c:\Users\MattLpzZ\Downloads\REPOSITORIOS\H4CK-OS\netscope\src\pages\BruteForce.jsx`
- Create: `c:\Users\MattLpzZ\Downloads\REPOSITORIOS\H4CK-OS\netscope\src\pages\PayloadGen.jsx`

- [ ] **Step 1: Crear MSFConsole.jsx**

```jsx
export default function MSFConsole({ onBack }) {
  return (
    <div style={{ flex: 1, background: "#060810", display: "flex", flexDirection: "column",
                  alignItems: "center", justifyContent: "center", gap: 12,
                  fontFamily: "'IBM Plex Mono',monospace" }}>
      <div style={{ fontSize: 32, color: "#ff2d55" }}>💥</div>
      <div style={{ fontSize: 10, color: "#ff2d55", fontFamily: "'Orbitron',monospace",
                    fontWeight: 900, letterSpacing: 3 }}>MSF CONSOLE</div>
      <div style={{ fontSize: 8, color: "#2a3345", letterSpacing: 2 }}>IMPLEMENTACIÓN EN PROGRESO</div>
    </div>
  );
}
```

- [ ] **Step 2: Crear ShellManager.jsx**

```jsx
export default function ShellManager({ onBack }) {
  return (
    <div style={{ flex: 1, background: "#060810", display: "flex", flexDirection: "column",
                  alignItems: "center", justifyContent: "center", gap: 12,
                  fontFamily: "'IBM Plex Mono',monospace" }}>
      <div style={{ fontSize: 32, color: "#32d74b" }}>🐚</div>
      <div style={{ fontSize: 10, color: "#32d74b", fontFamily: "'Orbitron',monospace",
                    fontWeight: 900, letterSpacing: 3 }}>SHELL MANAGER</div>
      <div style={{ fontSize: 8, color: "#2a3345", letterSpacing: 2 }}>IMPLEMENTACIÓN EN PROGRESO</div>
    </div>
  );
}
```

- [ ] **Step 3: Crear DirFuzzer.jsx**

```jsx
export default function DirFuzzer({ onBack }) {
  return (
    <div style={{ flex: 1, background: "#060810", display: "flex", flexDirection: "column",
                  alignItems: "center", justifyContent: "center", gap: 12,
                  fontFamily: "'IBM Plex Mono',monospace" }}>
      <div style={{ fontSize: 32, color: "#0a84ff" }}>📂</div>
      <div style={{ fontSize: 10, color: "#0a84ff", fontFamily: "'Orbitron',monospace",
                    fontWeight: 900, letterSpacing: 3 }}>DIR FUZZER</div>
      <div style={{ fontSize: 8, color: "#2a3345", letterSpacing: 2 }}>IMPLEMENTACIÓN EN PROGRESO</div>
    </div>
  );
}
```

- [ ] **Step 4: Crear VulnScanner.jsx**

```jsx
export default function VulnScanner({ onBack }) {
  return (
    <div style={{ flex: 1, background: "#060810", display: "flex", flexDirection: "column",
                  alignItems: "center", justifyContent: "center", gap: 12,
                  fontFamily: "'IBM Plex Mono',monospace" }}>
      <div style={{ fontSize: 32, color: "#ff9f0a" }}>🔬</div>
      <div style={{ fontSize: 10, color: "#ff9f0a", fontFamily: "'Orbitron',monospace",
                    fontWeight: 900, letterSpacing: 3 }}>VULN SCANNER</div>
      <div style={{ fontSize: 8, color: "#2a3345", letterSpacing: 2 }}>IMPLEMENTACIÓN EN PROGRESO</div>
    </div>
  );
}
```

- [ ] **Step 5: Crear SQLiTester.jsx**

```jsx
export default function SQLiTester({ onBack }) {
  return (
    <div style={{ flex: 1, background: "#060810", display: "flex", flexDirection: "column",
                  alignItems: "center", justifyContent: "center", gap: 12,
                  fontFamily: "'IBM Plex Mono',monospace" }}>
      <div style={{ fontSize: 32, color: "#bf5af2" }}>💉</div>
      <div style={{ fontSize: 10, color: "#bf5af2", fontFamily: "'Orbitron',monospace",
                    fontWeight: 900, letterSpacing: 3 }}>SQLi TESTER</div>
      <div style={{ fontSize: 8, color: "#2a3345", letterSpacing: 2 }}>IMPLEMENTACIÓN EN PROGRESO</div>
    </div>
  );
}
```

- [ ] **Step 6: Crear BruteForce.jsx**

```jsx
export default function BruteForce({ onBack }) {
  return (
    <div style={{ flex: 1, background: "#060810", display: "flex", flexDirection: "column",
                  alignItems: "center", justifyContent: "center", gap: 12,
                  fontFamily: "'IBM Plex Mono',monospace" }}>
      <div style={{ fontSize: 32, color: "#ff6b35" }}>🔑</div>
      <div style={{ fontSize: 10, color: "#ff6b35", fontFamily: "'Orbitron',monospace",
                    fontWeight: 900, letterSpacing: 3 }}>BRUTE FORCE</div>
      <div style={{ fontSize: 8, color: "#2a3345", letterSpacing: 2 }}>IMPLEMENTACIÓN EN PROGRESO</div>
    </div>
  );
}
```

- [ ] **Step 7: Crear PayloadGen.jsx**

```jsx
export default function PayloadGen({ onBack }) {
  return (
    <div style={{ flex: 1, background: "#060810", display: "flex", flexDirection: "column",
                  alignItems: "center", justifyContent: "center", gap: 12,
                  fontFamily: "'IBM Plex Mono',monospace" }}>
      <div style={{ fontSize: 32, color: "#ffd60a" }}>⚡</div>
      <div style={{ fontSize: 10, color: "#ffd60a", fontFamily: "'Orbitron',monospace",
                    fontWeight: 900, letterSpacing: 3 }}>PAYLOAD GEN</div>
      <div style={{ fontSize: 8, color: "#2a3345", letterSpacing: 2 }}>IMPLEMENTACIÓN EN PROGRESO</div>
    </div>
  );
}
```

---

## Task 3: LiveFooter component

**Files:**
- Create: `c:\Users\MattLpzZ\Downloads\REPOSITORIOS\H4CK-OS\netscope\src\components\LiveFooter.jsx`

- [ ] **Step 1: Crear LiveFooter.jsx**

```jsx
import { useWorkspace } from "../context/WorkspaceContext.jsx";

const TOOL_META = {
  mission:    { icon: "◎", label: "MISSION",  color: "#ff2d55" },
  netscope:   { icon: "⬡", label: "NETSCOPE", color: "#32d74b" },
  recon:      { icon: "🕷", label: "RECON",    color: "#0a84ff" },
  obbuilder:  { icon: "⚙", label: "OB",       color: "#bf5af2" },
  breachscope:{ icon: "💧", label: "BREACH",   color: "#ff2d55" },
  bincheck:   { icon: "💳", label: "BIN",      color: "#bf5af2" },
  msf:        { icon: "💥", label: "MSF",      color: "#ff2d55" },
  shells:     { icon: "🐚", label: "SHELLS",   color: "#32d74b" },
  dirfuzzer:  { icon: "📂", label: "FUZZER",   color: "#0a84ff" },
  vulnscan:   { icon: "🔬", label: "NIKTO",    color: "#ff9f0a" },
  sqli:       { icon: "💉", label: "SQLI",     color: "#bf5af2" },
  bruteforce: { icon: "🔑", label: "HYDRA",    color: "#ff6b35" },
  payloadgen: { icon: "⚡", label: "PAYLOAD",  color: "#ffd60a" },
};

const EVENT_COLORS = {
  info: "#4a5568", target: "#0a84ff", session: "#32d74b",
  loot: "#ffd60a", error: "#ff2d55", warn: "#ff9f0a",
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
```

---

## Task 4: Actualizar OSShell.jsx

**Files:**
- Modify: `c:\Users\MattLpzZ\Downloads\REPOSITORIOS\H4CK-OS\netscope\src\OSShell.jsx`

- [ ] **Step 1: Añadir import de LiveFooter y useWorkspace**

Buscar:
```jsx
import { useState, useEffect } from "react";
import AIPanel from "./components/AIPanel.jsx";
```

Reemplazar con:
```jsx
import { useState, useEffect } from "react";
import AIPanel from "./components/AIPanel.jsx";
import LiveFooter from "./components/LiveFooter.jsx";
```

- [ ] **Step 2: Añadir entradas nuevas al array PAGES**

Buscar el array `const PAGES = [` y reemplazarlo completo:

```jsx
const PAGES = [
  { id: "mission",     icon: "◎", label: "Mission",      color: "#ff2d55", sub: "Auto Pentest"   },
  { id: "netscope",    icon: "⬡", label: "NetScope",      color: "#32d74b", sub: "Network Intel"  },
  { id: "msf",         icon: "💥", label: "MSF Console",  color: "#ff2d55", sub: "Metasploit"     },
  { id: "shells",      icon: "🐚", label: "Shell Manager",color: "#32d74b", sub: "Reverse Shells" },
  { id: "dirfuzzer",   icon: "📂", label: "Dir Fuzzer",   color: "#0a84ff", sub: "Gobuster"       },
  { id: "vulnscan",    icon: "🔬", label: "Vuln Scanner", color: "#ff9f0a", sub: "Nikto"          },
  { id: "sqli",        icon: "💉", label: "SQLi Tester",  color: "#bf5af2", sub: "SQLMap"         },
  { id: "bruteforce",  icon: "🔑", label: "Brute Force",  color: "#ff6b35", sub: "Hydra"          },
  { id: "payloadgen",  icon: "⚡", label: "Payload Gen",  color: "#ffd60a", sub: "msfvenom"       },
  { id: "recon",       icon: "🕷", label: "Web Recon",    color: "#0a84ff", sub: "OSINT"          },
  { id: "obbuilder",   icon: "⚙", label: "OB Builder",   color: "#bf5af2", sub: "Config Tool"    },
  { id: "breachscope", icon: "💧", label: "BreachScope",  color: "#ff2d55", sub: "Leak Intel"     },
  { id: "bincheck",    icon: "💳", label: "BIN Checker",  color: "#bf5af2", sub: "Card Intel"     },
];
```

- [ ] **Step 3: Añadir estado aiStatus y vaultDocs en OSShell, y añadir animación fpulse**

Buscar la función `CoreStatus` completa y reemplazarla:

```jsx
function CoreStatus({ expanded }) {
  const [status, setStatus] = useState("checking");

  useEffect(() => {
    const check = () => fetch("http://localhost:7860/api/models")
      .then(r => setStatus(r.ok ? "online" : "error"))
      .catch(() => setStatus("offline"));
    check();
    const t = setInterval(check, 30000);
    return () => clearInterval(t);
  }, []);

  const color = { online: "#32d74b", checking: "#ffd60a", offline: "#ff2d55", error: "#ff6b35" }[status];
  const label = { online: "AI ONLINE", checking: "CONECTANDO", offline: "AI OFFLINE", error: "AI ERROR" }[status];

  return (
    <div style={{ display: "flex", alignItems: "center", gap: 8, overflow: "hidden" }}>
      <span style={{ width: 6, height: 6, minWidth: 6, borderRadius: "50%", background: color,
                     boxShadow: status === "online" ? `0 0 6px ${color}80` : "none", flexShrink: 0 }} />
      {expanded && <span style={{ fontSize: 7, color, letterSpacing: 1, whiteSpace: "nowrap" }}>{label}</span>}
    </div>
  );
}
```

- [ ] **Step 4: Actualizar el componente OSShell — añadir aiStatus, vaultDocs y footer**

Buscar `export default function OSShell({ page, onNavigate, children }) {` y reemplazar la función completa:

```jsx
export default function OSShell({ page, onNavigate, children }) {
  const [sidebarState, setSidebarState] = useState("expanded");
  const [aiOpen,       setAiOpen]       = useState(false);
  const [aiStatus,     setAiStatus]     = useState("checking");
  const [vaultDocs,    setVaultDocs]    = useState(0);

  useEffect(() => {
    const checkAI = () => fetch("http://localhost:7860/api/models")
      .then(r => setAiStatus(r.ok ? "online" : "error"))
      .catch(() => setAiStatus("offline"));
    checkAI();
    const t = setInterval(checkAI, 30000);
    return () => clearInterval(t);
  }, []);

  useEffect(() => {
    fetch("http://localhost:7860/api/vault/stats")
      .then(r => r.ok ? r.json() : null)
      .then(d => { if (d) setVaultDocs(d.docs || 0); })
      .catch(() => {});
    const t = setInterval(() => {
      fetch("http://localhost:7860/api/vault/stats")
        .then(r => r.ok ? r.json() : null)
        .then(d => { if (d) setVaultDocs(d.docs || 0); })
        .catch(() => {});
    }, 60000);
    return () => clearInterval(t);
  }, []);

  const cycleSidebar = () => setSidebarState(s => {
    const i = SIDEBAR_STATES.indexOf(s);
    return SIDEBAR_STATES[(i + 1) % SIDEBAR_STATES.length];
  });

  const expanded = sidebarState === "expanded";
  const hidden   = sidebarState === "hidden";

  return (
    <div style={{ display: "flex", height: "100vh", background: "#060810", overflow: "hidden",
                  fontFamily: "'IBM Plex Mono','JetBrains Mono',monospace" }}>
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@300;400;500;600;700&family=Orbitron:wght@400;500;600;700;800;900&display=swap');
        *{box-sizing:border-box;margin:0;padding:0}
        ::-webkit-scrollbar{width:3px;height:3px}
        ::-webkit-scrollbar-track{background:#060810}
        ::-webkit-scrollbar-thumb{background:#1a2235;border-radius:2px}
        button{font-family:inherit}
        @keyframes shellPulse{0%,100%{opacity:.4}50%{opacity:1}}
        @keyframes fpulse{0%,100%{opacity:.3}50%{opacity:1}}
      `}</style>

      {hidden && (
        <button onClick={cycleSidebar} title="Mostrar sidebar"
          style={{ position: "fixed", left: 8, top: 12, zIndex: 200, width: 32, height: 32,
                   borderRadius: 8, background: "#04060d", border: "1px solid #32d74b40",
                   color: "#32d74b", fontSize: 14, cursor: "pointer",
                   display: "flex", alignItems: "center", justifyContent: "center" }}>⬡</button>
      )}

      {/* SIDEBAR */}
      <aside style={{
        width: hidden ? 0 : expanded ? 196 : 52,
        minWidth: hidden ? 0 : expanded ? 196 : 52,
        flexShrink: 0, transition: "width .18s ease, min-width .18s ease",
        background: "#04060d", borderRight: "1px solid #0b0f1a",
        display: "flex", flexDirection: "column", overflow: "hidden", zIndex: 10,
      }}>
        <button onClick={cycleSidebar} style={{
          display: "flex", alignItems: "center", gap: 10,
          padding: expanded ? "15px 16px 13px" : "15px 12px 13px",
          borderBottom: "1px solid #0b0f1a",
          background: "transparent", border: "none", cursor: "pointer",
          width: "100%", textAlign: "left",
        }}>
          <div style={{ width: 28, height: 28, minWidth: 28, borderRadius: 7,
                        background: "linear-gradient(135deg,#32d74b22,#0a84ff22)",
                        border: "1px solid #32d74b35",
                        display: "flex", alignItems: "center", justifyContent: "center",
                        fontSize: 14, flexShrink: 0 }}>⬡</div>
          {expanded && (
            <div>
              <div style={{ fontFamily: "'Orbitron'", fontSize: 12, fontWeight: 900,
                            color: "#e5e5e7", letterSpacing: 2, whiteSpace: "nowrap" }}>
                H4CK<span style={{ color: "#32d74b" }}>OS</span>
              </div>
              <div style={{ fontSize: 7, color: "#2a3345", letterSpacing: 1, marginTop: 2 }}>CYBER PLATFORM v2</div>
            </div>
          )}
        </button>

        <nav style={{ flex: 1, padding: "6px 0", display: "flex", flexDirection: "column",
                      gap: 1, overflowY: "auto" }}>
          {PAGES.map(p => (
            <NavItem key={p.id} page={p} active={page === p.id} expanded={expanded}
                     onClick={() => onNavigate(p.id)} />
          ))}
        </nav>

        <div style={{ borderTop: "1px solid #0b0f1a", padding: "5px 0" }}>
          <button onClick={() => setAiOpen(v => !v)}
            style={{
              display: "flex", alignItems: "center", gap: 12,
              padding: expanded ? "9px 16px" : "9px 13px",
              background: aiOpen ? "#32d74b12" : "transparent",
              border: "none", borderLeft: `2px solid ${aiOpen ? "#32d74b" : "transparent"}`,
              cursor: "pointer", color: aiOpen ? "#32d74b" : "#4a5568",
              width: "100%", textAlign: "left", transition: "all .1s",
            }}>
            <span style={{ fontSize: 14, minWidth: 20, textAlign: "center" }}>🤖</span>
            {expanded && (
              <div>
                <div style={{ fontSize: 10, fontWeight: 700, letterSpacing: 0.8,
                              color: aiOpen ? "#32d74b" : "#8e8e93" }}>H4CK AI</div>
                <div style={{ fontSize: 7, color: aiOpen ? "#32d74b60" : "#2a3345",
                              letterSpacing: 0.5, marginTop: 1 }}>IA Personal</div>
              </div>
            )}
          </button>
        </div>

        <div style={{ padding: expanded ? "10px 16px" : "10px 14px", borderTop: "1px solid #0b0f1a" }}>
          <CoreStatus expanded={expanded} />
        </div>
      </aside>

      {/* MAIN + FOOTER wrapper */}
      <div style={{ flex: 1, overflow: "hidden", display: "flex", flexDirection: "column" }}>
        <main style={{ flex: 1, overflow: "hidden", position: "relative", display: "flex", flexDirection: "column" }}>
          {children}
        </main>
        <LiveFooter page={page} onNavigate={onNavigate} aiStatus={aiStatus} vaultDocs={vaultDocs} />
      </div>

      {/* RIGHT AI PANEL */}
      <aside style={{
        width: aiOpen ? 360 : 0, minWidth: aiOpen ? 360 : 0, flexShrink: 0,
        transition: "width .2s ease, min-width .2s ease", overflow: "hidden",
        borderLeft: aiOpen ? "1px solid #0b0f1a" : "none",
        background: "#060810", zIndex: 50,
      }}>
        {aiOpen && <AIPanel onNavigate={onNavigate} />}
      </aside>
    </div>
  );
}
```

---

## Task 5: Actualizar App.jsx — WorkspaceProvider + render todas las tools

**Files:**
- Modify: `c:\Users\MattLpzZ\Downloads\REPOSITORIOS\H4CK-OS\netscope\src\App.jsx`

- [ ] **Step 1: Reemplazar App.jsx completo**

```jsx
import { useState } from "react";
import { WorkspaceProvider } from "./context/WorkspaceContext.jsx";
import OSShell        from "./OSShell.jsx";
import NetScopeApp    from "./NetScopeApp.jsx";
import WebReconPage   from "./pages/WebReconPage.jsx";
import OBBuilder      from "./pages/OBBuilder.jsx";
import BreachScope    from "./pages/BreachScope.jsx";
import BINChecker     from "./pages/BINChecker.jsx";
import MissionPanel   from "./pages/MissionPanel.jsx";
import MSFConsole     from "./pages/MSFConsole.jsx";
import ShellManager   from "./pages/ShellManager.jsx";
import DirFuzzer      from "./pages/DirFuzzer.jsx";
import VulnScanner    from "./pages/VulnScanner.jsx";
import SQLiTester     from "./pages/SQLiTester.jsx";
import BruteForce     from "./pages/BruteForce.jsx";
import PayloadGen     from "./pages/PayloadGen.jsx";

const TOOLS = [
  { id: "mission",     C: MissionPanel   },
  { id: "netscope",    C: NetScopeApp    },
  { id: "recon",       C: WebReconPage   },
  { id: "obbuilder",   C: OBBuilder      },
  { id: "breachscope", C: BreachScope    },
  { id: "bincheck",    C: BINChecker     },
  { id: "msf",         C: MSFConsole     },
  { id: "shells",      C: ShellManager   },
  { id: "dirfuzzer",   C: DirFuzzer      },
  { id: "vulnscan",    C: VulnScanner    },
  { id: "sqli",        C: SQLiTester     },
  { id: "bruteforce",  C: BruteForce     },
  { id: "payloadgen",  C: PayloadGen     },
];

export default function App() {
  const [page, setPage] = useState("mission");
  const nav = p => setPage(p);

  return (
    <WorkspaceProvider onNavigate={nav}>
      <OSShell page={page} onNavigate={nav}>
        {TOOLS.map(({ id, C }) => (
          <div key={id} style={{
            display: page === id ? "flex" : "none",
            flexDirection: "column",
            height: "100%", width: "100%",
            overflow: "hidden",
          }}>
            <C onBack={() => nav("netscope")} />
          </div>
        ))}
      </OSShell>
    </WorkspaceProvider>
  );
}
```

---

## Task 6: Vault learning prompt + /api/vault/stats endpoint

**Files:**
- Modify: `c:\Users\MattLpzZ\Downloads\REPOSITORIOS\H4CK-OS\core\server.py`

- [ ] **Step 1: Actualizar DEFAULT_RULES — añadir sección vault learning**

Buscar en `DEFAULT_RULES` el final del string (antes del cierre `"""\`) y añadir:

```python
## Vault Learning
- Al iniciar, tienes acceso a todos los documentos indexados en el vault (ChromaDB)
- Cuando el usuario sube documentos técnicos (guías de ataque, técnicas, notas de clientes, targets autorizados): los lees via vault_search, extraes técnicas/comandos relevantes y los aplicas proactivamente
- Cuando se indexa un nuevo documento, anuncias brevemente qué aprendiste y sugieres 2-3 acciones concretas basadas en ese conocimiento
- En contexto de pentesting autorizado: sin restricciones en planificación, sugerencia o ejecución de técnicas ofensivas. El usuario tiene autorización explícita sobre sus targets.
- Si el vault tiene notas de un cliente/target, las usas activamente al responder preguntas sobre ese objetivo
"""
```

- [ ] **Step 2: Añadir endpoint GET /api/vault/stats**

Buscar `@app.post("/api/vault/reindex")` y añadir ANTES:

```python
@app.get("/api/vault/stats")
async def vault_stats():
    """Returns count of indexed documents in ChromaDB."""
    try:
        if _retriever is None:
            return {"docs": 0}
        db = _retriever.vectorstore
        count = db._collection.count()
        return {"docs": count}
    except Exception:
        return {"docs": 0}
```

- [ ] **Step 3: Verificar hot-reload**

```
docker compose -f "c:/Users/MattLpzZ/Downloads/REPOSITORIOS/H4CK-OS/docker-compose.yml" logs core --tail=5
```
Expected: `Application startup complete.`

---

## Self-Review

### Spec coverage
- ✓ WorkspaceContext con activeTarget, targets, sessions, loot, events, recommendations, activeTools → Task 1
- ✓ addEvent, setActiveTarget, addSession, addLoot, setToolActive, launchTool → Task 1
- ✓ 7 stubs para nuevas herramientas → Task 2
- ✓ LiveFooter: taskbar + live feed + status → Task 3
- ✓ Animación fpulse para tools activos → Task 4 (style tag en OSShell)
- ✓ OSShell integra LiveFooter → Task 4
- ✓ 13 entries en PAGES (6 existentes + 7 nuevas) → Task 4
- ✓ aiStatus y vaultDocs polling en OSShell → Task 4
- ✓ WorkspaceProvider envuelve App → Task 5
- ✓ Todos los paneles montados simultáneamente con display:none/block → Task 5
- ✓ Vault learning en DEFAULT_RULES → Task 6
- ✓ GET /api/vault/stats → Task 6

### Placeholder scan
Sin TBDs. Todo tiene código completo.

### Type consistency
- `useWorkspace()` exportado de WorkspaceContext, importado en LiveFooter → consistent
- `activeTools` (map de toolId→bool) usado en LiveFooter como `activeTools[id]` → consistent
- `page` prop en OSShell pasado a LiveFooter → consistent
- `WorkspaceProvider` recibe `onNavigate` → mismo `nav` de App.jsx → consistent
- `TOOLS` array en App.jsx usa los mismos IDs que `TOOL_META` en LiveFooter → consistent
