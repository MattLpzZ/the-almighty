# Target Board + Tool Interconnect + 7 New Tools — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Expand WorkspaceContext into a full Target Board, connect all tools via "+ Board" / "Send to" buttons, implement 5 stub tool UIs, and add 7 new tools (XSS, SSRF/CORS, JWT, Hash, Encoder, HTTP Repeater, API Fuzzer).

**Architecture:** A shared `TargetBoard` drawer (right side, fixed) accumulates targets/ports/CVEs/creds/findings from every tool. A reusable `BoardButton` component provides "+ Board" and "Send to ▸" actions on any result. Tools pre-fill from a `pendingAction` in WorkspaceContext when launched via "Send to".

**Tech Stack:** React 18 + Vite · FastAPI (Python) · ToolTerminal component (already exists for SSE streaming) · WorkspaceContext (React Context)

---

## File Map

**Create:**
- `netscope/src/components/BoardButton.jsx` — reusable "+ Board" / "Send to ▸" button pair
- `netscope/src/components/TargetBoard.jsx` — right drawer with 6 tabs
- `netscope/src/pages/VulnScanner.jsx` — rewrite stub
- `netscope/src/pages/DirFuzzer.jsx` — rewrite stub
- `netscope/src/pages/BruteForce.jsx` — rewrite stub
- `netscope/src/pages/SQLiTester.jsx` — rewrite stub
- `netscope/src/pages/PayloadGen.jsx` — rewrite stub
- `netscope/src/pages/XSSTester.jsx`
- `netscope/src/pages/SSRFChecker.jsx`
- `netscope/src/pages/JWTAnalyzer.jsx`
- `netscope/src/pages/HashCracker.jsx`
- `netscope/src/pages/EncoderDecoder.jsx`
- `netscope/src/pages/HTTPRepeater.jsx`
- `netscope/src/pages/APIFuzzer.jsx`
- `wordlists/api-endpoints.txt`

**Modify:**
- `netscope/src/context/WorkspaceContext.jsx` — add ports/cves/creds/findings/pendingAction
- `netscope/src/OSShell.jsx` — board toggle button + 7 new PAGES entries
- `netscope/src/App.jsx` — 7 new TOOLS imports + TargetBoard mount
- `netscope/src/NetScopeApp.jsx` — auto-push scan results to board
- `netscope/src/components/WebRecon.jsx` — board button on subdomain rows
- `netscope/src/pages/BreachScope.jsx` — board button on breach rows
- `core/server.py` — 6 new endpoints
- `core/Dockerfile` — add passlib

---

## Task 1: Expand WorkspaceContext

**Files:**
- Modify: `netscope/src/context/WorkspaceContext.jsx`

- [ ] **Step 1: Replace the file with the expanded version**

```jsx
import { createContext, useContext, useState, useCallback, useEffect } from "react";

const WorkspaceContext = createContext(null);

function loadBoard() {
  try { return JSON.parse(localStorage.getItem("h4ck_board") || "{}"); } catch { return {}; }
}

export function WorkspaceProvider({ children, onNavigate }) {
  const saved = loadBoard();

  const [activeTarget,    setActiveTargetState] = useState("");
  const [targets,         setTargets]           = useState(saved.targets   || []);
  const [ports,           setPorts]             = useState(saved.ports     || []);
  const [cves,            setCves]              = useState(saved.cves      || []);
  const [creds,           setCreds]             = useState(saved.creds     || []);
  const [findings,        setFindings]          = useState(saved.findings  || []);
  const [sessions,        setSessions]          = useState([]);
  const [loot,            setLoot]              = useState([]);
  const [events,          setEvents]            = useState([]);
  const [recommendations, setRecommendations]   = useState([]);
  const [activeToolsMap,  setActiveToolsMap]    = useState({});
  const [pendingAction,   setPendingAction]      = useState(null);
  const [boardOpen,       setBoardOpen]          = useState(false);

  // Persist board to localStorage whenever it changes
  useEffect(() => {
    localStorage.setItem("h4ck_board", JSON.stringify({ targets, ports, cves, creds, findings }));
  }, [targets, ports, cves, creds, findings]);

  const addEvent = useCallback((tool, msg, type = "info") => {
    const ev = {
      time: new Date().toLocaleTimeString("es", { hour: "2-digit", minute: "2-digit", second: "2-digit" }),
      tool, msg, type,
    };
    setEvents(prev => [...prev.slice(-49), ev]);
  }, []);

  const setActiveTarget = useCallback((t) => {
    setActiveTargetState(t);
    if (t) {
      const val = typeof t === "string" ? t : t.value;
      setTargets(prev => prev.some(x => x.value === val) ? prev : [...prev, { id: Date.now(), value: val, type: "ip", addedFrom: "workspace" }]);
    }
    addEvent("WORKSPACE", `Target activo: ${typeof t === "string" ? t : t?.value}`, "target");
  }, [addEvent]);

  const addTarget = useCallback((item) => {
    const t = typeof item === "string"
      ? { id: Date.now(), value: item, type: "ip", addedFrom: "unknown" }
      : { id: Date.now(), ...item };
    setTargets(prev => prev.some(x => x.value === t.value) ? prev : [...prev, t]);
    addEvent("BOARD", `IP/dominio: ${t.value}`, "target");
  }, [addEvent]);

  const addPort = useCallback((item) => {
    const p = { id: Date.now(), ...item };
    setPorts(prev => prev.some(x => x.targetId === p.targetId && x.port === p.port) ? prev : [...prev, p]);
    addEvent("BOARD", `Puerto: ${p.port}/${p.service} en ${p.targetId}`, "info");
  }, [addEvent]);

  const addCve = useCallback((item) => {
    const c = { id: Date.now(), ...item };
    setCves(prev => prev.some(x => x.cveId === c.cveId && x.targetId === c.targetId) ? prev : [...prev, c]);
    addEvent("BOARD", `CVE: ${c.cveId} (${c.cvss || "?"}) en ${c.targetId}`, "warn");
  }, [addEvent]);

  const addCred = useCallback((item) => {
    const c = { id: Date.now(), ...item };
    setCreds(prev => [...prev, c]);
    addEvent("BOARD", `Credencial: ${c.user}:${c.pass} @ ${c.service}`, "loot");
  }, [addEvent]);

  const addFinding = useCallback((item) => {
    const f = { id: Date.now(), ...item };
    setFindings(prev => [...prev, f]);
    addEvent("BOARD", `Hallazgo [${f.type}]: ${(f.url || f.detail || "").slice(0, 50)}`, "warn");
  }, [addEvent]);

  const removeItem = useCallback((type, id) => {
    if (type === "target")  setTargets(prev  => prev.filter(x => x.id !== id));
    if (type === "port")    setPorts(prev    => prev.filter(x => x.id !== id));
    if (type === "cve")     setCves(prev     => prev.filter(x => x.id !== id));
    if (type === "cred")    setCreds(prev    => prev.filter(x => x.id !== id));
    if (type === "finding") setFindings(prev => prev.filter(x => x.id !== id));
  }, []);

  const clearBoard = useCallback(() => {
    setTargets([]); setPorts([]); setCves([]); setCreds([]); setFindings([]);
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

  const launchTool = useCallback((toolId, data) => {
    if (data) {
      const val = typeof data === "string" ? data : data.value || data.host || "";
      if (val) setActiveTargetState(val);
    }
    setPendingAction({ toolId, data });
    onNavigate(toolId);
  }, [onNavigate]);

  return (
    <WorkspaceContext.Provider value={{
      activeTarget, targets, ports, cves, creds, findings, sessions, loot,
      events, recommendations, activeTools: activeToolsMap,
      pendingAction, boardOpen,
      setActiveTarget, addTarget, addPort, addCve, addCred, addFinding,
      removeItem, clearBoard, addEvent, addSession, addLoot,
      setRecommendations, setToolActive, launchTool,
      setPendingAction, setBoardOpen,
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

- [ ] **Step 2: Verify dev server starts without errors**

```bash
cd H4CK-OS/netscope && npm run dev
```
Expected: No console errors about WorkspaceContext.

- [ ] **Step 3: Commit**

```bash
git add netscope/src/context/WorkspaceContext.jsx
git commit -m "feat: expand WorkspaceContext with ports/cves/creds/findings/pendingAction + localStorage persistence"
```

---

## Task 2: Create BoardButton shared component

**Files:**
- Create: `netscope/src/components/BoardButton.jsx`

- [ ] **Step 1: Create the file**

```jsx
import { useState } from "react";
import { useWorkspace } from "../context/WorkspaceContext.jsx";

const SEND_TO = {
  ip:      [{ id: "netscope", l: "NetScope" }, { id: "vulnscan", l: "Vuln Scanner" }, { id: "dirfuzzer", l: "Dir Fuzzer" }, { id: "bruteforce", l: "Brute Force" }, { id: "recon", l: "Web Recon" }],
  domain:  [{ id: "recon", l: "Web Recon" }, { id: "dirfuzzer", l: "Dir Fuzzer" }, { id: "sqli", l: "SQLi" }, { id: "xss", l: "XSS Tester" }],
  port:    [{ id: "bruteforce", l: "Brute Force" }, { id: "msf", l: "MSF Console" }],
  cve:     [{ id: "msf", l: "MSF Console" }, { id: "payloadgen", l: "Payload Gen" }],
  url:     [{ id: "sqli", l: "SQLi" }, { id: "xss", l: "XSS Tester" }, { id: "dirfuzzer", l: "Dir Fuzzer" }, { id: "repeater", l: "HTTP Repeater" }, { id: "ssrf", l: "SSRF" }],
  cred:    [{ id: "bruteforce", l: "Brute Force" }, { id: "msf", l: "MSF Console" }],
  hash:    [{ id: "hash", l: "Hash Cracker" }],
  jwt:     [{ id: "jwt", l: "JWT Analyzer" }],
  finding: [{ id: "repeater", l: "HTTP Repeater" }, { id: "xss", l: "XSS Tester" }, { id: "sqli", l: "SQLi" }],
};

const BTN = {
  padding: "2px 7px", fontSize: 8, borderRadius: 4, cursor: "pointer",
  fontFamily: "'IBM Plex Mono',monospace", border: "1px solid #1a2540",
  background: "#0b0f1a", color: "#8e8e93", letterSpacing: 0.5,
};

export default function BoardButton({ item, type }) {
  const { addTarget, addPort, addCve, addCred, addFinding, launchTool, setBoardOpen } = useWorkspace();
  const [open, setOpen] = useState(false);

  function save() {
    if (type === "ip" || type === "domain") addTarget({ value: item.value, type, addedFrom: item.addedFrom || "tool" });
    else if (type === "port")    addPort(item);
    else if (type === "cve")     addCve(item);
    else if (type === "cred")    addCred(item);
    else if (type === "finding") addFinding(item);
    setBoardOpen(true);
  }

  const options = SEND_TO[type] || [];

  return (
    <span style={{ display: "inline-flex", gap: 3, position: "relative", alignItems: "center" }}>
      <button onClick={save} style={{ ...BTN, color: "#32d74b", borderColor: "#32d74b30" }}>+ Board</button>
      {options.length > 0 && (
        <button onClick={() => setOpen(v => !v)} style={BTN}>Send to ▸</button>
      )}
      {open && (
        <div style={{ position: "absolute", top: "100%", right: 0, zIndex: 200, marginTop: 2, background: "#080c14", border: "1px solid #1a2540", borderRadius: 6, overflow: "hidden", minWidth: 130 }}
             onMouseLeave={() => setOpen(false)}>
          {options.map(o => (
            <button key={o.id}
              onClick={() => { launchTool(o.id, item); setOpen(false); }}
              style={{ display: "block", width: "100%", padding: "6px 12px", background: "transparent", border: "none", borderBottom: "1px solid #0e1424", color: "#c8ccd4", fontSize: 9, textAlign: "left", cursor: "pointer", fontFamily: "inherit" }}
              onMouseEnter={e => e.currentTarget.style.background = "#0e1424"}
              onMouseLeave={e => e.currentTarget.style.background = "transparent"}>
              {o.l}
            </button>
          ))}
        </div>
      )}
    </span>
  );
}
```

- [ ] **Step 2: Verify it renders without import errors** (will be used in Task 3+)

- [ ] **Step 3: Commit**

```bash
git add netscope/src/components/BoardButton.jsx
git commit -m "feat: add BoardButton shared component with Send to dropdown"
```

---

## Task 3: Create TargetBoard drawer

**Files:**
- Create: `netscope/src/components/TargetBoard.jsx`

- [ ] **Step 1: Create the file**

```jsx
import { useState } from "react";
import { useWorkspace } from "../context/WorkspaceContext.jsx";

const TABS = ["Targets", "Ports", "CVEs", "Creds", "Findings", "Sessions"];
const SEVERITY_COLOR = { critical: "#ff2d55", high: "#ff6b35", medium: "#ffd60a", low: "#32d74b", info: "#0a84ff" };

function Row({ label, sub, onRemove, onSend, sendOptions = [] }) {
  const [open, setOpen] = useState(false);
  return (
    <div style={{ padding: "6px 10px", borderBottom: "1px solid #0a0e18", display: "flex", alignItems: "center", gap: 6 }}>
      <div style={{ flex: 1, minWidth: 0 }}>
        <div style={{ fontSize: 9, color: "#c8ccd4", fontWeight: 600, whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>{label}</div>
        {sub && <div style={{ fontSize: 7, color: "#4a5568", marginTop: 1 }}>{sub}</div>}
      </div>
      <div style={{ display: "flex", gap: 3, position: "relative", flexShrink: 0 }}>
        {sendOptions.length > 0 && (
          <>
            <button onClick={() => setOpen(v => !v)}
              style={{ fontSize: 7, padding: "2px 6px", background: "#0a84ff10", border: "1px solid #0a84ff30", borderRadius: 3, color: "#0a84ff", cursor: "pointer" }}>
              →
            </button>
            {open && (
              <div style={{ position: "absolute", bottom: "100%", right: 0, zIndex: 300, background: "#080c14", border: "1px solid #1a2540", borderRadius: 6, overflow: "hidden", minWidth: 120, marginBottom: 2 }}
                   onMouseLeave={() => setOpen(false)}>
                {sendOptions.map(o => (
                  <button key={o.id} onClick={() => { o.action(); setOpen(false); }}
                    style={{ display: "block", width: "100%", padding: "5px 10px", background: "transparent", border: "none", borderBottom: "1px solid #0e1424", color: "#c8ccd4", fontSize: 8, textAlign: "left", cursor: "pointer", fontFamily: "inherit" }}
                    onMouseEnter={e => e.currentTarget.style.background = "#0e1424"}
                    onMouseLeave={e => e.currentTarget.style.background = "transparent"}>
                    {o.label}
                  </button>
                ))}
              </div>
            )}
          </>
        )}
        <button onClick={onRemove}
          style={{ fontSize: 8, padding: "2px 5px", background: "#ff2d5510", border: "1px solid #ff2d5530", borderRadius: 3, color: "#ff2d55", cursor: "pointer" }}>
          ✕
        </button>
      </div>
    </div>
  );
}

export default function TargetBoard() {
  const {
    boardOpen, setBoardOpen,
    targets, ports, cves, creds, findings, sessions,
    removeItem, clearBoard, launchTool,
  } = useWorkspace();

  const [tab, setTab] = useState(0);

  const counts = [targets.length, ports.length, cves.length, creds.length, findings.length, sessions.length];
  const total = counts.reduce((a, b) => a + b, 0);

  if (!boardOpen) {
    return (
      <button onClick={() => setBoardOpen(true)}
        title="Target Board"
        style={{ position: "fixed", right: 8, top: 12, zIndex: 200, width: 32, height: 32, borderRadius: 8, background: "#04060d", border: `1px solid ${total > 0 ? "#32d74b40" : "#1a2540"}`, color: total > 0 ? "#32d74b" : "#4a5568", fontSize: 12, cursor: "pointer", display: "flex", alignItems: "center", justifyContent: "center", flexDirection: "column" }}>
        ◎
        {total > 0 && <span style={{ fontSize: 6, color: "#32d74b" }}>{total}</span>}
      </button>
    );
  }

  return (
    <aside style={{ width: 300, minWidth: 300, flexShrink: 0, background: "#04060d", borderLeft: "1px solid #0b0f1a", display: "flex", flexDirection: "column", overflow: "hidden", zIndex: 50 }}>
      {/* Header */}
      <div style={{ padding: "10px 12px", borderBottom: "1px solid #0b0f1a", display: "flex", alignItems: "center", gap: 8 }}>
        <span style={{ fontFamily: "'Orbitron',monospace", fontSize: 9, fontWeight: 900, color: "#32d74b", letterSpacing: 2, flex: 1 }}>TARGET BOARD</span>
        <button onClick={clearBoard} style={{ fontSize: 7, padding: "2px 7px", background: "#ff2d5510", border: "1px solid #ff2d5530", borderRadius: 3, color: "#ff2d5580", cursor: "pointer" }}>CLEAR</button>
        <button onClick={() => setBoardOpen(false)} style={{ fontSize: 12, background: "transparent", border: "none", color: "#4a5568", cursor: "pointer" }}>✕</button>
      </div>

      {/* Tabs */}
      <div style={{ display: "flex", borderBottom: "1px solid #0b0f1a", flexShrink: 0 }}>
        {TABS.map((t, i) => (
          <button key={t} onClick={() => setTab(i)}
            style={{ flex: 1, padding: "6px 0", background: "transparent", border: "none", borderBottom: tab === i ? "2px solid #32d74b" : "2px solid transparent", color: tab === i ? "#32d74b" : "#3a4555", fontSize: 7, cursor: "pointer", fontFamily: "inherit", letterSpacing: 0.5 }}>
            {t}{counts[i] > 0 && ` (${counts[i]})`}
          </button>
        ))}
      </div>

      {/* Content */}
      <div style={{ flex: 1, overflowY: "auto" }}>
        {tab === 0 && (
          <>
            {targets.length === 0 && <Empty />}
            {targets.map(t => (
              <Row key={t.id} label={t.value} sub={`${t.type} · ${t.addedFrom}`}
                onRemove={() => removeItem("target", t.id)}
                sendOptions={[
                  { id: "netscope", label: "NetScope", action: () => launchTool("netscope", t) },
                  { id: "vulnscan", label: "Vuln Scanner", action: () => launchTool("vulnscan", t) },
                  { id: "dirfuzzer", label: "Dir Fuzzer", action: () => launchTool("dirfuzzer", t) },
                  { id: "bruteforce", label: "Brute Force", action: () => launchTool("bruteforce", t) },
                  { id: "recon", label: "Web Recon", action: () => launchTool("recon", t) },
                ]}
              />
            ))}
          </>
        )}
        {tab === 1 && (
          <>
            {ports.length === 0 && <Empty />}
            {ports.map(p => (
              <Row key={p.id} label={`${p.port}/${p.service}`} sub={p.targetId}
                onRemove={() => removeItem("port", p.id)}
                sendOptions={[
                  { id: "bruteforce", label: "Brute Force", action: () => launchTool("bruteforce", { value: p.targetId, port: p.port, service: p.service }) },
                  { id: "msf", label: "MSF Console", action: () => launchTool("msf", { value: p.targetId }) },
                ]}
              />
            ))}
          </>
        )}
        {tab === 2 && (
          <>
            {cves.length === 0 && <Empty />}
            {cves.map(c => (
              <Row key={c.id}
                label={c.cveId}
                sub={`CVSS:${c.cvss || "?"} · ${c.targetId}`}
                onRemove={() => removeItem("cve", c.id)}
                sendOptions={[
                  { id: "msf", label: "MSF Console", action: () => launchTool("msf", { value: c.targetId, cveId: c.cveId, msfModule: c.msfModule }) },
                  { id: "payloadgen", label: "Payload Gen", action: () => launchTool("payloadgen", { value: c.targetId }) },
                ]}
              />
            ))}
          </>
        )}
        {tab === 3 && (
          <>
            {creds.length === 0 && <Empty />}
            {creds.map(c => (
              <Row key={c.id} label={`${c.user}:${c.pass}`} sub={`${c.service} @ ${c.targetId || ""}`}
                onRemove={() => removeItem("cred", c.id)}
                sendOptions={[
                  { id: "msf", label: "MSF Console", action: () => launchTool("msf", { value: c.targetId }) },
                ]}
              />
            ))}
          </>
        )}
        {tab === 4 && (
          <>
            {findings.length === 0 && <Empty />}
            {findings.map(f => (
              <Row key={f.id}
                label={f.url || f.detail || f.type}
                sub={`[${f.type}] ${f.severity || ""}`}
                onRemove={() => removeItem("finding", f.id)}
                sendOptions={[
                  { id: "repeater", label: "HTTP Repeater", action: () => launchTool("repeater", { value: f.url }) },
                  { id: "sqli", label: "SQLi Tester", action: () => launchTool("sqli", { value: f.url }) },
                  { id: "xss", label: "XSS Tester", action: () => launchTool("xss", { value: f.url }) },
                ]}
              />
            ))}
          </>
        )}
        {tab === 5 && (
          <>
            {sessions.length === 0 && <Empty />}
            {sessions.map(s => (
              <Row key={s.id} label={`${s.type || "shell"} @ ${s.host || "?"}`} sub={`port ${s.port || "?"}`}
                onRemove={() => removeItem("session", s.id)}
                sendOptions={[]}
              />
            ))}
          </>
        )}
      </div>
    </aside>
  );
}

function Empty() {
  return <div style={{ padding: 20, textAlign: "center", color: "#2a3345", fontSize: 9 }}>Vacío</div>;
}
```

- [ ] **Step 2: Commit**

```bash
git add netscope/src/components/TargetBoard.jsx
git commit -m "feat: add TargetBoard drawer with 6 tabs and Send to actions"
```

---

## Task 4: Wire TargetBoard into OSShell + App.jsx

**Files:**
- Modify: `netscope/src/OSShell.jsx`
- Modify: `netscope/src/App.jsx`

- [ ] **Step 1: In `OSShell.jsx`, add `boardOpen`/`setBoardOpen` from WorkspaceContext and mount the TargetBoard**

At the top of `OSShell.jsx`, add after the existing imports:
```jsx
import TargetBoard from "./components/TargetBoard.jsx";
import { useWorkspace } from "./context/WorkspaceContext.jsx";
```

Inside the `OSShell` function body, add after the `const [vaultDocs...` line:
```jsx
const { boardOpen } = useWorkspace();
```

In the JSX, replace the closing `</div>` of the `{/* MAIN + FOOTER */}` section (the one wrapping main + LiveFooter) and the existing right AI panel, adding TargetBoard between them:

Find:
```jsx
      {/* RIGHT AI PANEL */}
      <aside style={{
        width: aiOpen ? 360 : 0,
```

Replace with:
```jsx
      {/* TARGET BOARD */}
      {boardOpen && <TargetBoard />}

      {/* RIGHT AI PANEL */}
      <aside style={{
        width: aiOpen ? 360 : 0,
```

- [ ] **Step 2: Add TargetBoard toggle button in the OSShell header area**

In `OSShell.jsx`, find the `{/* FLOATING toggle when sidebar hidden */}` block and add after it:
```jsx
      {/* Board toggle button — fixed top-right */}
```
Note: TargetBoard already renders its own collapsed toggle button when `boardOpen` is false (see TargetBoard.jsx), so no extra button needed in OSShell.

- [ ] **Step 3: Add 7 new PAGES entries to `OSShell.jsx`**

Find the closing `];` of the `PAGES` array (after `bincheck`), and add before it:
```jsx
  { id: "xss",      icon: "⚡", label: "XSS Tester",    color: "#ff9f0a", sub: "Reflejo/DOM",  help: "Detecta vulnerabilidades XSS reflejadas inyectando payloads en parámetros GET/POST." },
  { id: "ssrf",     icon: "🔁", label: "SSRF / CORS",   color: "#ff6b35", sub: "Server-Side",  help: "Prueba SSRF mandando el servidor contra URLs internas, y detecta CORS mal configurado." },
  { id: "jwt",      icon: "🔐", label: "JWT Analyzer",  color: "#bf5af2", sub: "Token Attack", help: "Decodifica JWTs, prueba algoritmo none y bruteforcea el secret con wordlist." },
  { id: "hash",     icon: "🔓", label: "Hash Cracker",  color: "#0a84ff", sub: "Wordlist",     help: "Identifica tipo de hash y lo crackea contra rockyou u otra wordlist." },
  { id: "encoder",  icon: "🔄", label: "Encoder",       color: "#32d74b", sub: "Encode/Decode",help: "Convierte entre Base64, URL, HTML, Hex, ROT13 y JWT decode." },
  { id: "repeater", icon: "↩",  label: "HTTP Repeater", color: "#ffd60a", sub: "Request",      help: "Envía requests HTTP con control total de método, headers y body. Mini Burp Repeater." },
  { id: "apifuzz",  icon: "🕸",  label: "API Fuzzer",   color: "#ff2d55", sub: "Endpoints",    help: "Enumera endpoints REST probando paths comunes, detecta 200/403/500 responses." },
```

- [ ] **Step 4: Verify dev server — sidebar shows new tools**

```bash
cd H4CK-OS/netscope && npm run dev
```
Open http://localhost:5173 — check that 7 new entries appear in the sidebar (even if pages are not yet created, clicking them should render nothing).

- [ ] **Step 5: Commit**

```bash
git add netscope/src/OSShell.jsx netscope/src/App.jsx
git commit -m "feat: wire TargetBoard into OSShell, add 7 new PAGES entries"
```

---

## Task 5: Implement VulnScanner.jsx

**Files:**
- Modify: `netscope/src/pages/VulnScanner.jsx`

- [ ] **Step 1: Replace the stub**

```jsx
import { useState, useEffect } from "react";
import ToolTerminal from "../components/ToolTerminal.jsx";
import { useWorkspace } from "../context/WorkspaceContext.jsx";

export default function VulnScanner() {
  const [target, setTarget] = useState("");
  const [port,   setPort]   = useState("80");
  const { pendingAction, setPendingAction, addFinding, addCve } = useWorkspace();

  useEffect(() => {
    if (pendingAction?.toolId === "vulnscan") {
      const d = pendingAction.data;
      if (d?.value) setTarget(d.value);
      setPendingAction(null);
    }
  }, [pendingAction, setPendingAction]);

  function onResult(lines) {
    // Parse CVEs from nikto output (e.g. "CVE-2021-...")
    const cveRe = /CVE-\d{4}-\d+/g;
    const found = new Set();
    lines.forEach(l => { const m = l.text.match(cveRe); if (m) m.forEach(c => found.add(c)); });
    found.forEach(cveId => addCve({ targetId: target.trim(), cveId, cvss: null, description: "", msfModule: "" }));
    // Parse findings
    lines.forEach(l => {
      if (l.text.includes("OSVDB") || l.text.includes("+ /")) {
        addFinding({ targetId: target.trim(), type: "web-vuln", url: `http://${target.trim()}`, detail: l.text.slice(0, 120), severity: "medium" });
      }
    });
  }

  const S = { width: "100%", background: "#04060d", border: "1px solid #1a2540", borderRadius: 5, padding: "6px 8px", color: "#c8ccd4", fontSize: 9, fontFamily: "inherit" };
  const L = { fontSize: 8, color: "#4a5568", letterSpacing: 1, marginBottom: 4, display: "block" };

  return (
    <ToolTerminal
      toolId="vulnscan"
      title="VULN SCANNER"
      icon="🔬"
      color="#ff9f0a"
      endpoint="/api/tools/vulnscan"
      buildBody={() => target.trim() ? { target: target.trim(), port } : null}
      onResult={onResult}
      renderControls={running => (
        <>
          <label style={L}>TARGET (IP o dominio)</label>
          <input value={target} onChange={e => setTarget(e.target.value)} placeholder="192.168.1.50" disabled={running} style={S} />
          <label style={{ ...L, marginTop: 8 }}>PUERTO</label>
          <input value={port} onChange={e => setPort(e.target.value)} placeholder="80" disabled={running} style={S} />
          <div style={{ fontSize: 7, color: "#2a3345", marginTop: 8, lineHeight: 1.5 }}>
            Nikto — detecta config insegura, CVEs, headers faltantes, archivos expuestos.
          </div>
        </>
      )}
    />
  );
}
```

- [ ] **Step 2: Test**

Navigate to Vuln Scanner in the app. Enter `testphp.vulnweb.com`, click EJECUTAR. Verify SSE output streams in the terminal panel.

- [ ] **Step 3: Commit**

```bash
git add netscope/src/pages/VulnScanner.jsx
git commit -m "feat: implement VulnScanner with Nikto SSE streaming and board integration"
```

---

## Task 6: Implement DirFuzzer.jsx

**Files:**
- Modify: `netscope/src/pages/DirFuzzer.jsx`

- [ ] **Step 1: Replace the stub**

```jsx
import { useState, useEffect } from "react";
import ToolTerminal from "../components/ToolTerminal.jsx";
import { useWorkspace } from "../context/WorkspaceContext.jsx";

export default function DirFuzzer() {
  const [url, setUrl]   = useState("");
  const [ext, setExt]   = useState("");
  const { pendingAction, setPendingAction, addFinding } = useWorkspace();

  useEffect(() => {
    if (pendingAction?.toolId === "dirfuzzer") {
      const d = pendingAction.data;
      if (d?.value) setUrl(d.value.startsWith("http") ? d.value : `http://${d.value}`);
      setPendingAction(null);
    }
  }, [pendingAction, setPendingAction]);

  function onResult(lines) {
    lines.forEach(l => {
      // Gobuster: "Found: /path (Status: 200) [Size: 1234]"
      const m = l.text.match(/(?:Found|\/\S+)\s+\(Status:\s*(\d+)\)/);
      const path = l.text.match(/\/([\w./%-]+)/)?.[0];
      if (m && path) {
        const status = parseInt(m[1]);
        if ([200, 403, 301, 302].includes(status)) {
          addFinding({ targetId: url, type: "api-endpoint", url: `${url.replace(/\/$/, "")}${path}`, detail: `Status: ${status}`, severity: status === 200 ? "medium" : "low" });
        }
      }
    });
  }

  const S = { width: "100%", background: "#04060d", border: "1px solid #1a2540", borderRadius: 5, padding: "6px 8px", color: "#c8ccd4", fontSize: 9, fontFamily: "inherit" };
  const L = { fontSize: 8, color: "#4a5568", letterSpacing: 1, marginBottom: 4, display: "block" };

  return (
    <ToolTerminal
      toolId="dirfuzzer"
      title="DIR FUZZER"
      icon="📂"
      color="#0a84ff"
      endpoint="/api/tools/dirfuzz"
      buildBody={() => url.trim() ? { url: url.trim(), ext: ext.trim() } : null}
      onResult={onResult}
      renderControls={running => (
        <>
          <label style={L}>URL BASE</label>
          <input value={url} onChange={e => setUrl(e.target.value)} placeholder="http://target.com" disabled={running} style={S} />
          <label style={{ ...L, marginTop: 8 }}>EXTENSIONES (opcional)</label>
          <input value={ext} onChange={e => setExt(e.target.value)} placeholder="php,html,txt" disabled={running} style={S} />
          <div style={{ fontSize: 7, color: "#2a3345", marginTop: 8, lineHeight: 1.5 }}>
            Gobuster — fuerza bruta de rutas y archivos. Rutas encontradas van al Board automáticamente.
          </div>
        </>
      )}
    />
  );
}
```

- [ ] **Step 2: Test — navigate to Dir Fuzzer, run against `http://testphp.vulnweb.com`**

- [ ] **Step 3: Commit**

```bash
git add netscope/src/pages/DirFuzzer.jsx
git commit -m "feat: implement DirFuzzer with Gobuster SSE streaming and board integration"
```

---

## Task 7: Implement BruteForce.jsx

**Files:**
- Modify: `netscope/src/pages/BruteForce.jsx`

- [ ] **Step 1: Replace the stub**

```jsx
import { useState, useEffect } from "react";
import ToolTerminal from "../components/ToolTerminal.jsx";
import { useWorkspace } from "../context/WorkspaceContext.jsx";

const PROTOCOLS = ["ssh", "ftp", "http-post-form", "mysql", "rdp", "telnet", "smtp", "pop3", "mssql", "vnc"];

export default function BruteForce() {
  const [host,  setHost]  = useState("");
  const [proto, setProto] = useState("ssh");
  const [port,  setPort]  = useState("22");
  const [user,  setUser]  = useState("admin");
  const [passwords, setPasswords] = useState("");
  const { pendingAction, setPendingAction, addCred } = useWorkspace();

  const PORT_MAP = { ssh: "22", ftp: "21", mysql: "3306", rdp: "3389", telnet: "23", smtp: "25", mssql: "1433", vnc: "5900" };

  useEffect(() => {
    if (pendingAction?.toolId === "bruteforce") {
      const d = pendingAction.data;
      if (d?.value || d?.host) setHost(d.value || d.host);
      if (d?.port) setPort(String(d.port));
      if (d?.service) { setProto(d.service.toLowerCase()); setPort(PORT_MAP[d.service.toLowerCase()] || d.port || "22"); }
      setPendingAction(null);
    }
  }, [pendingAction, setPendingAction]);

  function onResult(lines) {
    lines.forEach(l => {
      // Hydra: "[ssh] host: 1.2.3.4 login: admin password: secret"
      const m = l.text.match(/\[(\w+)\]\s+host:\s+(\S+)\s+login:\s+(\S+)\s+password:\s+(\S+)/);
      if (m) addCred({ targetId: host, service: m[1], host: m[2], user: m[3], pass: m[4], valid: true });
    });
  }

  const S = { width: "100%", background: "#04060d", border: "1px solid #1a2540", borderRadius: 5, padding: "6px 8px", color: "#c8ccd4", fontSize: 9, fontFamily: "inherit" };
  const L = { fontSize: 8, color: "#4a5568", letterSpacing: 1, marginBottom: 4, display: "block" };

  return (
    <ToolTerminal
      toolId="bruteforce"
      title="BRUTE FORCE"
      icon="🔑"
      color="#ff6b35"
      endpoint="/api/tools/bruteforce"
      buildBody={() => host.trim() ? { target: host.trim(), protocol: proto, port, username: user, passwords } : null}
      onResult={onResult}
      renderControls={running => (
        <>
          <label style={L}>HOST</label>
          <input value={host} onChange={e => setHost(e.target.value)} placeholder="192.168.1.50" disabled={running} style={S} />
          <label style={{ ...L, marginTop: 8 }}>PROTOCOLO</label>
          <select value={proto} onChange={e => { setProto(e.target.value); setPort(PORT_MAP[e.target.value] || port); }} disabled={running} style={S}>
            {PROTOCOLS.map(p => <option key={p}>{p}</option>)}
          </select>
          <label style={{ ...L, marginTop: 8 }}>PUERTO</label>
          <input value={port} onChange={e => setPort(e.target.value)} disabled={running} style={S} />
          <label style={{ ...L, marginTop: 8 }}>USUARIO</label>
          <input value={user} onChange={e => setUser(e.target.value)} placeholder="admin" disabled={running} style={S} />
          <label style={{ ...L, marginTop: 8 }}>CONTRASEÑAS (una por línea, vacío = lista default)</label>
          <textarea value={passwords} onChange={e => setPasswords(e.target.value)} rows={4} disabled={running} placeholder={"admin\npassword\n123456"} style={{ ...S, resize: "vertical", lineHeight: 1.5 }} />
          <div style={{ fontSize: 7, color: "#2a3345", marginTop: 8 }}>
            Hydra — credenciales válidas se guardan en el Board automáticamente.
          </div>
        </>
      )}
    />
  );
}
```

- [ ] **Step 2: Test — navigate to Brute Force, enter a local SSH host**

- [ ] **Step 3: Commit**

```bash
git add netscope/src/pages/BruteForce.jsx
git commit -m "feat: implement BruteForce with Hydra SSE streaming and board credential capture"
```

---

## Task 8: Implement SQLiTester.jsx

**Files:**
- Modify: `netscope/src/pages/SQLiTester.jsx`

- [ ] **Step 1: Replace the stub**

```jsx
import { useState, useEffect } from "react";
import ToolTerminal from "../components/ToolTerminal.jsx";
import { useWorkspace } from "../context/WorkspaceContext.jsx";

export default function SQLiTester() {
  const [url,   setUrl]   = useState("");
  const [data,  setData]  = useState("");
  const [level, setLevel] = useState(1);
  const [risk,  setRisk]  = useState(1);
  const { pendingAction, setPendingAction, addFinding } = useWorkspace();

  useEffect(() => {
    if (pendingAction?.toolId === "sqli") {
      const d = pendingAction.data;
      if (d?.value) setUrl(d.value);
      setPendingAction(null);
    }
  }, [pendingAction, setPendingAction]);

  function onResult(lines) {
    lines.forEach(l => {
      if (l.text.toLowerCase().includes("is vulnerable") || l.text.includes("sqlmap identified")) {
        addFinding({ targetId: url, type: "sqli", url, detail: l.text.slice(0, 120), severity: "high" });
      }
    });
  }

  const S = { width: "100%", background: "#04060d", border: "1px solid #1a2540", borderRadius: 5, padding: "6px 8px", color: "#c8ccd4", fontSize: 9, fontFamily: "inherit" };
  const L = { fontSize: 8, color: "#4a5568", letterSpacing: 1, marginBottom: 4, display: "block" };

  return (
    <ToolTerminal
      toolId="sqli"
      title="SQLi TESTER"
      icon="💉"
      color="#bf5af2"
      endpoint="/api/tools/sqli"
      buildBody={() => url.trim() ? { url: url.trim(), data, level, risk } : null}
      onResult={onResult}
      renderControls={running => (
        <>
          <label style={L}>URL TARGET</label>
          <input value={url} onChange={e => setUrl(e.target.value)} placeholder="http://target.com/page?id=1" disabled={running} style={S} />
          <label style={{ ...L, marginTop: 8 }}>DATA (POST body, opcional)</label>
          <input value={data} onChange={e => setData(e.target.value)} placeholder="user=admin&pass=test" disabled={running} style={S} />
          <div style={{ display: "flex", gap: 8, marginTop: 8 }}>
            <div style={{ flex: 1 }}>
              <label style={L}>LEVEL (1-5)</label>
              <input type="number" min={1} max={5} value={level} onChange={e => setLevel(+e.target.value)} disabled={running} style={S} />
            </div>
            <div style={{ flex: 1 }}>
              <label style={L}>RISK (1-3)</label>
              <input type="number" min={1} max={3} value={risk} onChange={e => setRisk(+e.target.value)} disabled={running} style={S} />
            </div>
          </div>
          <div style={{ fontSize: 7, color: "#2a3345", marginTop: 8 }}>
            SQLMap — inyecciones confirmadas se guardan en el Board.
          </div>
        </>
      )}
    />
  );
}
```

- [ ] **Step 2: Commit**

```bash
git add netscope/src/pages/SQLiTester.jsx
git commit -m "feat: implement SQLiTester with SQLMap SSE streaming and board finding capture"
```

---

## Task 9: Implement PayloadGen.jsx

**Files:**
- Modify: `netscope/src/pages/PayloadGen.jsx`

- [ ] **Step 1: Replace the stub**

```jsx
import { useState, useEffect } from "react";
import ToolTerminal from "../components/ToolTerminal.jsx";
import { useWorkspace } from "../context/WorkspaceContext.jsx";

const PAYLOADS = [
  "linux/x64/meterpreter/reverse_tcp",
  "linux/x86/meterpreter/reverse_tcp",
  "windows/x64/meterpreter/reverse_tcp",
  "windows/meterpreter/reverse_tcp",
  "php/meterpreter/reverse_tcp",
  "python/meterpreter/reverse_tcp",
  "java/meterpreter/reverse_tcp",
  "cmd/unix/reverse_bash",
  "linux/x64/shell/reverse_tcp",
];
const FORMATS = ["elf", "exe", "dll", "raw", "py", "php", "jsp", "war", "sh"];

export default function PayloadGen() {
  const [payload, setPayload] = useState(PAYLOADS[0]);
  const [lhost,   setLhost]   = useState("192.168.1.100");
  const [lport,   setLport]   = useState("4444");
  const [fmt,     setFmt]     = useState("elf");
  const { pendingAction, setPendingAction, activeTarget } = useWorkspace();

  useEffect(() => {
    if (pendingAction?.toolId === "payloadgen") {
      const d = pendingAction.data;
      if (d?.value) setLhost(d.value);
      setPendingAction(null);
    }
  }, [pendingAction, setPendingAction]);

  const S = { width: "100%", background: "#04060d", border: "1px solid #1a2540", borderRadius: 5, padding: "6px 8px", color: "#c8ccd4", fontSize: 9, fontFamily: "inherit" };
  const L = { fontSize: 8, color: "#4a5568", letterSpacing: 1, marginBottom: 4, display: "block" };

  return (
    <ToolTerminal
      toolId="payloadgen"
      title="PAYLOAD GEN"
      icon="⚡"
      color="#ffd60a"
      endpoint="/api/tools/payload"
      buildBody={() => lhost.trim() ? { payload, lhost: lhost.trim(), lport, fmt } : null}
      renderControls={running => (
        <>
          <label style={L}>PAYLOAD</label>
          <select value={payload} onChange={e => setPayload(e.target.value)} disabled={running} style={S}>
            {PAYLOADS.map(p => <option key={p}>{p}</option>)}
          </select>
          <label style={{ ...L, marginTop: 8 }}>LHOST (tu IP)</label>
          <input value={lhost} onChange={e => setLhost(e.target.value)} disabled={running} style={S} />
          <div style={{ display: "flex", gap: 8, marginTop: 8 }}>
            <div style={{ flex: 1 }}>
              <label style={L}>LPORT</label>
              <input value={lport} onChange={e => setLport(e.target.value)} disabled={running} style={S} />
            </div>
            <div style={{ flex: 1 }}>
              <label style={L}>FORMATO</label>
              <select value={fmt} onChange={e => setFmt(e.target.value)} disabled={running} style={S}>
                {FORMATS.map(f => <option key={f}>{f}</option>)}
              </select>
            </div>
          </div>
          <div style={{ fontSize: 7, color: "#2a3345", marginTop: 8 }}>
            msfvenom — el output se imprime en la terminal. Copia el binario o comando.
          </div>
        </>
      )}
    />
  );
}
```

- [ ] **Step 2: Commit**

```bash
git add netscope/src/pages/PayloadGen.jsx
git commit -m "feat: implement PayloadGen with msfvenom SSE streaming"
```

---

## Task 10: Auto-push NetScope scan results to Board

**Files:**
- Modify: `netscope/src/NetScopeApp.jsx`

- [ ] **Step 1: Add import for useWorkspace at the top of NetScopeApp.jsx**

Add after the last existing import:
```jsx
import { useWorkspace } from "./context/WorkspaceContext.jsx";
```

- [ ] **Step 2: Destructure board actions inside the component**

Find this line (around line 60):
```jsx
  const IA_URL = "http://localhost:7860";
```

Add before it:
```jsx
  const { addTarget, addPort, addCve, addEvent: boardEvent } = useWorkspace();
```

- [ ] **Step 3: Auto-push after real scan completes**

Find (around line 220):
```jsx
      setSelected(target);
      setScanHistory(prev => [{ ts: Date.now(), ip: target, org: d.org, cc: d.cc,
```

Add after `setSelected(target);`:
```jsx
      // Auto-push to Target Board
      addTarget({ value: target, type: "ip", addedFrom: "netscope" });
      d.open.forEach(p => addPort({ targetId: target, port: p.port, service: p.n, state: "open", protocol: "tcp" }));
      d.vulns.forEach(v => addCve({ targetId: target, cveId: v.id, cvss: v.s, description: v.name || "", msfModule: "" }));
      if (d.open.length || d.vulns.length) boardEvent("NETSCOPE", `${target}: ${d.open.length} puertos y ${d.vulns.length} CVEs → Board`, "info");
```

- [ ] **Step 4: Test — scan a real IP in NetScope, open Target Board and verify ports + CVEs appear**

- [ ] **Step 5: Commit**

```bash
git add netscope/src/NetScopeApp.jsx
git commit -m "feat: auto-push NetScope scan results (IP/ports/CVEs) to Target Board"
```

---

## Task 11: Board button on WebRecon subdomains

**Files:**
- Modify: `netscope/src/components/WebRecon.jsx`

- [ ] **Step 1: Add BoardButton import at the top of WebRecon.jsx**

After the existing `import { useState, useEffect } from "react";`:
```jsx
import BoardButton from "./BoardButton.jsx";
```

- [ ] **Step 2: Add board button to the subdomain row**

Find (around line 939-943):
```jsx
                {results.subdomains.map(s => (
                  <div key={s} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: "5px 12px", borderBottom: "1px solid #0a0e18" }}>
                    <a href={`https://${s}`} target="_blank" rel="noopener noreferrer"
                      style={{ fontSize: 10, color: "#0a84ff", textDecoration: "none", fontFamily: "monospace" }}>{s}</a>
                    <Badge text="TLS" color="#0a84ff" />
```

Replace with:
```jsx
                {results.subdomains.map(s => (
                  <div key={s} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: "5px 12px", borderBottom: "1px solid #0a0e18" }}>
                    <a href={`https://${s}`} target="_blank" rel="noopener noreferrer"
                      style={{ fontSize: 10, color: "#0a84ff", textDecoration: "none", fontFamily: "monospace" }}>{s}</a>
                    <div style={{ display: "flex", gap: 4, alignItems: "center" }}>
                      <Badge text="TLS" color="#0a84ff" />
                      <BoardButton item={{ value: s, type: "domain", addedFrom: "webrecon" }} type="domain" />
                    </div>
```

- [ ] **Step 3: Commit**

```bash
git add netscope/src/components/WebRecon.jsx
git commit -m "feat: add board button to WebRecon subdomain rows"
```

---

## Task 12: Board button on BreachScope breach rows

**Files:**
- Modify: `netscope/src/pages/BreachScope.jsx`

- [ ] **Step 1: Add BoardButton import**

Add to top of `BreachScope.jsx`:
```jsx
import BoardButton from "../components/BoardButton.jsx";
```

- [ ] **Step 2: Find where breach items are rendered and add board button**

Search the file for `.map(b =>` or the breach list render. Look for the breach card rendering (a `div` with breach name and data classes). Add a `BoardButton` inside each breach card:

```jsx
<BoardButton
  item={{ value: b.Name, type: "finding", addedFrom: "breachscope", detail: `Breach: ${b.Name} — ${b.DataClasses?.slice(0,3).join(", ")}`, url: b.Domain ? `https://${b.Domain}` : "", severity: "high" }}
  type="finding"
/>
```

Place this button at the end of each breach row/card div.

- [ ] **Step 3: Commit**

```bash
git add netscope/src/pages/BreachScope.jsx
git commit -m "feat: add board button to BreachScope breach rows"
```

---

## Task 13: Add 6 new backend endpoints to server.py

**Files:**
- Modify: `core/server.py`

- [ ] **Step 1: Add XSS endpoint after the bruteforce endpoint block**

Find the line:
```python
@app.post("/api/tools/payload")
```

Add before it:

```python
# ── XSS Tester ─────────────────────────────────────────────────────────────
class XSSBody(BaseModel):
    url:    str
    params: list[str] = []
    method: str = "GET"

@app.post("/api/tools/xss")
async def tool_xss(body: XSSBody):
    import urllib.parse
    XSS_PAYLOADS = [
        "<script>alert(1)</script>",
        "<img src=x onerror=alert(1)>",
        "<svg onload=alert(1)>",
        "'\"><script>alert(1)</script>",
        "javascript:alert(1)",
        "<body onload=alert(1)>",
        "<details open ontoggle=alert(1)>",
    ]
    async def _run():
        url = body.url.strip()
        if not url.startswith("http"):
            url = f"http://{url}"
        parsed = urllib.parse.urlparse(url)
        qs = urllib.parse.parse_qs(parsed.query)
        params = body.params or list(qs.keys()) or ["q", "search", "id", "input"]
        yield sse({"type": "output", "line": f"[*] Probando {len(params)} parámetros con {len(XSS_PAYLOADS)} payloads"})
        import httpx
        async with httpx.AsyncClient(timeout=10, follow_redirects=True) as client:
            for param in params:
                for pl in XSS_PAYLOADS:
                    try:
                        if body.method.upper() == "GET":
                            test_qs = dict(qs)
                            test_qs[param] = [pl]
                            test_url = parsed._replace(query=urllib.parse.urlencode(test_qs, doseq=True)).geturl()
                            r = await client.get(test_url)
                        else:
                            r = await client.post(url, data={param: pl})
                        reflected = pl in r.text or urllib.parse.quote(pl) in r.text
                        status = "REFLECTED" if reflected else "clean"
                        color_tag = "[VULN]" if reflected else "[ ok ]"
                        yield sse({"type": "output", "line": f"{color_tag} param={param} | {pl[:30]} | {status}"})
                    except Exception as e:
                        yield sse({"type": "output", "line": f"[ERR] {param}: {e}"})
        yield sse({"type": "done", "code": 0})
    return StreamingResponse(_run(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# ── SSRF / CORS Checker ─────────────────────────────────────────────────────
class SSRFBody(BaseModel):
    url: str

@app.post("/api/tools/ssrf")
async def tool_ssrf(body: SSRFBody):
    async def _run():
        import httpx
        url = body.url.strip()
        if not url.startswith("http"):
            url = f"http://{url}"
        yield sse({"type": "output", "line": f"[*] Analizando: {url}"})
        # CORS check
        try:
            async with httpx.AsyncClient(timeout=8, follow_redirects=True) as c:
                r = await c.get(url, headers={"Origin": "https://evil.com"})
                acao = r.headers.get("access-control-allow-origin", "")
                acac = r.headers.get("access-control-allow-credentials", "")
                if acao == "*" or acao == "https://evil.com":
                    yield sse({"type": "output", "line": f"[VULN] CORS: Access-Control-Allow-Origin: {acao}"})
                    if acac.lower() == "true":
                        yield sse({"type": "output", "line": "[CRIT] CORS + credentials=true — explotable con cookies"})
                else:
                    yield sse({"type": "output", "line": f"[ ok ] CORS: {acao or 'no configurado'}"})
        except Exception as e:
            yield sse({"type": "output", "line": f"[ERR] CORS check: {e}"})
        # SSRF probes
        SSRF_URLS = ["http://127.0.0.1/", "http://localhost/", "http://169.254.169.254/latest/meta-data/",
                     "http://[::1]/", "file:///etc/passwd"]
        for probe in SSRF_URLS:
            try:
                payload_url = f"{url}?url={probe}&redirect={probe}&path={probe}"
                async with httpx.AsyncClient(timeout=5, follow_redirects=False) as c:
                    r = await c.get(payload_url)
                if r.status_code in (200, 301, 302) and any(x in r.text for x in ["root:", "ami-id", "localhost"]):
                    yield sse({"type": "output", "line": f"[VULN] SSRF: {probe} respondió (status {r.status_code})"})
                else:
                    yield sse({"type": "output", "line": f"[ ok ] {probe}: {r.status_code}"})
            except Exception as e:
                yield sse({"type": "output", "line": f"[ ok ] {probe}: sin respuesta ({type(e).__name__})"})
        yield sse({"type": "done", "code": 0})
    return StreamingResponse(_run(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# ── JWT Analyzer ────────────────────────────────────────────────────────────
class JWTBody(BaseModel):
    token:    str
    mode:     str = "decode"   # decode | none-attack | bruteforce
    wordlist: str = "/opt/wordlists/rockyou.txt"

@app.post("/api/tools/jwt")
async def tool_jwt(body: JWTBody):
    import base64, hmac, hashlib
    async def _run():
        token = body.token.strip()
        parts = token.split(".")
        if len(parts) != 3:
            yield sse({"type": "output", "line": "[ERR] Token no tiene formato JWT (header.payload.signature)"}); yield sse({"type": "done", "code": 1}); return
        def b64d(s):
            s += "=" * (-len(s) % 4)
            try: return json.loads(base64.urlsafe_b64decode(s))
            except: return {}
        header  = b64d(parts[0])
        payload = b64d(parts[1])
        yield sse({"type": "output", "line": f"[HEADER]  {json.dumps(header)}"})
        yield sse({"type": "output", "line": f"[PAYLOAD] {json.dumps(payload)}"})
        alg = header.get("alg", "?")
        yield sse({"type": "output", "line": f"[ALG] {alg}"})
        if body.mode == "none-attack":
            fake_header = base64.urlsafe_b64encode(json.dumps({"alg":"none","typ":"JWT"}).encode()).rstrip(b"=").decode()
            fake_token  = f"{fake_header}.{parts[1]}."
            yield sse({"type": "output", "line": f"[NONE] Token con alg=none: {fake_token}"})
        elif body.mode == "bruteforce":
            if alg not in ("HS256", "HS384", "HS512"):
                yield sse({"type": "output", "line": f"[SKIP] Bruteforce solo para HMAC (algoritmo es {alg})"}); yield sse({"type": "done", "code": 0}); return
            h_map = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
            h_fn  = h_map[alg]
            msg   = f"{parts[0]}.{parts[1]}".encode()
            try:
                with open(body.wordlist, encoding="utf-8", errors="ignore") as f:
                    for i, line in enumerate(f):
                        secret = line.strip()
                        sig = base64.urlsafe_b64encode(hmac.new(secret.encode(), msg, h_fn).digest()).rstrip(b"=").decode()
                        if sig == parts[2]:
                            yield sse({"type": "output", "line": f"[CRACK] Secret encontrado: {secret}"})
                            yield sse({"type": "done", "code": 0}); return
                        if i % 50000 == 0:
                            yield sse({"type": "output", "line": f"[...] {i:,} passwords probados"})
                yield sse({"type": "output", "line": "[FAIL] Secret no encontrado en la wordlist"})
            except FileNotFoundError:
                yield sse({"type": "output", "line": f"[ERR] Wordlist no encontrada: {body.wordlist}"})
        yield sse({"type": "done", "code": 0})
    return StreamingResponse(_run(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# ── Hash Cracker ────────────────────────────────────────────────────────────
class HashBody(BaseModel):
    hash:     str
    wordlist: str = "/opt/wordlists/rockyou.txt"

@app.post("/api/tools/hash")
async def tool_hash(body: HashBody):
    async def _run():
        import hashlib
        h = body.hash.strip()
        # Detect type
        if len(h) == 32:   htype = "md5"
        elif len(h) == 40: htype = "sha1"
        elif len(h) == 64: htype = "sha256"
        elif h.startswith("$2b$") or h.startswith("$2a$"): htype = "bcrypt"
        elif len(h) == 128: htype = "sha512"
        else: htype = "unknown"
        yield sse({"type": "output", "line": f"[*] Hash: {h}"})
        yield sse({"type": "output", "line": f"[*] Tipo detectado: {htype}"})
        if htype == "bcrypt":
            yield sse({"type": "output", "line": "[*] bcrypt — intentando con passlib..."})
            try:
                from passlib.hash import bcrypt as _bcrypt
                with open(body.wordlist, encoding="utf-8", errors="ignore") as f:
                    for i, line in enumerate(f):
                        pw = line.strip()
                        if _bcrypt.verify(pw, h):
                            yield sse({"type": "output", "line": f"[CRACK] Password: {pw}"}); yield sse({"type": "done", "code": 0}); return
                        if i % 1000 == 0: yield sse({"type": "output", "line": f"[...] {i:,} probados"})
            except Exception as e:
                yield sse({"type": "output", "line": f"[ERR] {e}"})
        elif htype in ("md5", "sha1", "sha256", "sha512"):
            fn_map = {"md5": hashlib.md5, "sha1": hashlib.sha1, "sha256": hashlib.sha256, "sha512": hashlib.sha512}
            fn = fn_map[htype]
            try:
                with open(body.wordlist, encoding="utf-8", errors="ignore") as f:
                    for i, line in enumerate(f):
                        pw = line.strip()
                        if fn(pw.encode()).hexdigest() == h:
                            yield sse({"type": "output", "line": f"[CRACK] Password: {pw}"}); yield sse({"type": "done", "code": 0}); return
                        if i % 100000 == 0: yield sse({"type": "output", "line": f"[...] {i:,} probados"})
                yield sse({"type": "output", "line": "[FAIL] No encontrado en wordlist"})
            except FileNotFoundError:
                yield sse({"type": "output", "line": f"[ERR] Wordlist no encontrada: {body.wordlist}"})
        else:
            yield sse({"type": "output", "line": "[ERR] Tipo de hash no soportado"})
        yield sse({"type": "done", "code": 0})
    return StreamingResponse(_run(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# ── HTTP Repeater ───────────────────────────────────────────────────────────
class RepeaterBody(BaseModel):
    method:            str  = "GET"
    url:               str
    headers:           dict = {}
    body:              str  = ""
    follow_redirects:  bool = True

@app.post("/api/tools/repeater")
async def tool_repeater(body: RepeaterBody):
    import httpx, time
    url = body.url.strip()
    if not url.startswith("http"):
        url = f"http://{url}"
    try:
        t0 = time.monotonic()
        async with httpx.AsyncClient(timeout=15, follow_redirects=body.follow_redirects) as c:
            req  = c.build_request(body.method.upper(), url, headers=body.headers or {},
                                   content=body.body.encode() if body.body else None)
            resp = await c.send(req)
        ms = int((time.monotonic() - t0) * 1000)
        return {
            "status_code": resp.status_code,
            "headers":     dict(resp.headers),
            "body":        resp.text[:50000],
            "time_ms":     ms,
            "url":         str(resp.url),
        }
    except Exception as e:
        raise HTTPException(status_code=502, detail=str(e))


# ── API Fuzzer ──────────────────────────────────────────────────────────────
class APIFuzzBody(BaseModel):
    base_url: str
    wordlist: str = "/opt/wordlists/api-endpoints.txt"
    methods:  list[str] = ["GET"]

@app.post("/api/tools/apifuzz")
async def tool_apifuzz(body: APIFuzzBody):
    async def _run():
        import httpx
        base = body.base_url.strip().rstrip("/")
        if not base.startswith("http"):
            base = f"http://{base}"
        try:
            paths = open(body.wordlist).read().splitlines()
        except FileNotFoundError:
            yield sse({"type": "output", "line": f"[ERR] Wordlist no encontrada: {body.wordlist}"}); yield sse({"type": "done", "code": 1}); return
        yield sse({"type": "output", "line": f"[*] Fuzzing {base} con {len(paths)} paths"})
        async with httpx.AsyncClient(timeout=6, follow_redirects=False) as c:
            for path in paths:
                for method in body.methods:
                    url = f"{base}/{path.lstrip('/')}"
                    try:
                        r = await c.request(method, url)
                        if r.status_code in (200, 201, 204, 301, 302, 401, 403, 405, 500):
                            tag = "[FOUND]" if r.status_code < 400 else "[AUTH]" if r.status_code in (401, 403) else "[ERR5xx]" if r.status_code >= 500 else "[REDIR]"
                            yield sse({"type": "output", "line": f"{tag} {r.status_code} {method} {url}"})
                    except Exception:
                        pass
        yield sse({"type": "done", "code": 0})
    return StreamingResponse(_run(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})
```

- [ ] **Step 2: Add `httpx` to requirements.txt if not present**

```bash
grep -q "httpx" H4CK-OS/core/requirements.txt || echo "httpx" >> H4CK-OS/core/requirements.txt
```

- [ ] **Step 3: Restart backend and verify endpoints exist**

```bash
curl -X POST http://localhost:7860/api/tools/repeater \
  -H "Content-Type: application/json" \
  -d '{"url":"http://httpbin.org/get","method":"GET"}'
```
Expected: JSON with `status_code: 200`.

- [ ] **Step 4: Commit**

```bash
git add core/server.py core/requirements.txt
git commit -m "feat: add 6 new backend endpoints — XSS, SSRF/CORS, JWT, Hash, HTTP Repeater, API Fuzzer"
```

---

## Task 14: Create XSSTester.jsx

**Files:**
- Create: `netscope/src/pages/XSSTester.jsx`

- [ ] **Step 1: Create the file**

```jsx
import { useState, useEffect } from "react";
import ToolTerminal from "../components/ToolTerminal.jsx";
import { useWorkspace } from "../context/WorkspaceContext.jsx";

export default function XSSTester() {
  const [url,    setUrl]    = useState("");
  const [params, setParams] = useState("");
  const [method, setMethod] = useState("GET");
  const { pendingAction, setPendingAction, addFinding } = useWorkspace();

  useEffect(() => {
    if (pendingAction?.toolId === "xss") {
      const d = pendingAction.data;
      if (d?.value) setUrl(d.value);
      setPendingAction(null);
    }
  }, [pendingAction, setPendingAction]);

  function onResult(lines) {
    lines.forEach(l => {
      if (l.text.includes("[VULN]") && l.text.includes("REFLECTED")) {
        const paramMatch = l.text.match(/param=(\w+)/);
        addFinding({ targetId: url, type: "xss", url, payload: l.text, severity: "high", detail: `XSS reflejado en param ${paramMatch?.[1] || "?"}` });
      }
    });
  }

  const S = { width: "100%", background: "#04060d", border: "1px solid #1a2540", borderRadius: 5, padding: "6px 8px", color: "#c8ccd4", fontSize: 9, fontFamily: "inherit" };
  const L = { fontSize: 8, color: "#4a5568", letterSpacing: 1, marginBottom: 4, display: "block" };

  return (
    <ToolTerminal
      toolId="xss"
      title="XSS TESTER"
      icon="⚡"
      color="#ff9f0a"
      endpoint="/api/tools/xss"
      buildBody={() => url.trim() ? { url: url.trim(), params: params.split(",").map(s => s.trim()).filter(Boolean), method } : null}
      onResult={onResult}
      renderControls={running => (
        <>
          <label style={L}>URL TARGET</label>
          <input value={url} onChange={e => setUrl(e.target.value)} placeholder="http://target.com/search?q=test" disabled={running} style={S} />
          <label style={{ ...L, marginTop: 8 }}>PARÁMETROS (coma-separados, vacío = auto-detect)</label>
          <input value={params} onChange={e => setParams(e.target.value)} placeholder="q,search,input" disabled={running} style={S} />
          <label style={{ ...L, marginTop: 8 }}>MÉTODO</label>
          <select value={method} onChange={e => setMethod(e.target.value)} disabled={running} style={S}>
            <option>GET</option>
            <option>POST</option>
          </select>
          <div style={{ fontSize: 7, color: "#2a3345", marginTop: 8 }}>
            XSS reflejado confirmado → Board automáticamente.
          </div>
        </>
      )}
    />
  );
}
```

- [ ] **Step 2: Commit**

```bash
git add netscope/src/pages/XSSTester.jsx
git commit -m "feat: add XSSTester page with reflected XSS detection and board integration"
```

---

## Task 15: Create SSRFChecker.jsx

**Files:**
- Create: `netscope/src/pages/SSRFChecker.jsx`

- [ ] **Step 1: Create the file**

```jsx
import { useState, useEffect } from "react";
import ToolTerminal from "../components/ToolTerminal.jsx";
import { useWorkspace } from "../context/WorkspaceContext.jsx";

export default function SSRFChecker() {
  const [url, setUrl] = useState("");
  const { pendingAction, setPendingAction, addFinding } = useWorkspace();

  useEffect(() => {
    if (pendingAction?.toolId === "ssrf") {
      const d = pendingAction.data;
      if (d?.value) setUrl(d.value);
      setPendingAction(null);
    }
  }, [pendingAction, setPendingAction]);

  function onResult(lines) {
    lines.forEach(l => {
      if (l.text.includes("[VULN]")) {
        const type = l.text.includes("CORS") ? "cors" : "ssrf";
        addFinding({ targetId: url, type, url, detail: l.text.slice(0, 120), severity: "high" });
      }
    });
  }

  const S = { width: "100%", background: "#04060d", border: "1px solid #1a2540", borderRadius: 5, padding: "6px 8px", color: "#c8ccd4", fontSize: 9, fontFamily: "inherit" };
  const L = { fontSize: 8, color: "#4a5568", letterSpacing: 1, marginBottom: 4, display: "block" };

  return (
    <ToolTerminal
      toolId="ssrf"
      title="SSRF / CORS"
      icon="🔁"
      color="#ff6b35"
      endpoint="/api/tools/ssrf"
      buildBody={() => url.trim() ? { url: url.trim() } : null}
      onResult={onResult}
      renderControls={running => (
        <>
          <label style={L}>URL TARGET</label>
          <input value={url} onChange={e => setUrl(e.target.value)} placeholder="http://target.com/redirect?url=" disabled={running} style={S} />
          <div style={{ fontSize: 7, color: "#2a3345", marginTop: 8, lineHeight: 1.5 }}>
            Prueba CORS misconfiguration (Origin: evil.com) y SSRF con URLs internas. Hallazgos → Board.
          </div>
        </>
      )}
    />
  );
}
```

- [ ] **Step 2: Commit**

```bash
git add netscope/src/pages/SSRFChecker.jsx
git commit -m "feat: add SSRFChecker page for SSRF and CORS misconfiguration detection"
```

---

## Task 16: Create JWTAnalyzer.jsx

**Files:**
- Create: `netscope/src/pages/JWTAnalyzer.jsx`

- [ ] **Step 1: Create the file**

```jsx
import { useState, useEffect } from "react";
import ToolTerminal from "../components/ToolTerminal.jsx";
import { useWorkspace } from "../context/WorkspaceContext.jsx";

const MODES = [
  { id: "decode",      label: "Decode"        },
  { id: "none-attack", label: "Algoritmo None" },
  { id: "bruteforce",  label: "Bruteforce"    },
];

export default function JWTAnalyzer() {
  const [token,    setToken]    = useState("");
  const [mode,     setMode]     = useState("decode");
  const [wordlist, setWordlist] = useState("/opt/wordlists/rockyou.txt");
  const { pendingAction, setPendingAction, addCred } = useWorkspace();

  useEffect(() => {
    if (pendingAction?.toolId === "jwt") {
      const d = pendingAction.data;
      if (d?.value) setToken(d.value);
      setPendingAction(null);
    }
  }, [pendingAction, setPendingAction]);

  function onResult(lines) {
    lines.forEach(l => {
      if (l.text.includes("[CRACK] Secret encontrado:")) {
        const secret = l.text.split(":").slice(1).join(":").trim();
        addCred({ service: "jwt", user: "secret", pass: secret, targetId: "jwt" });
      }
    });
  }

  const S = { width: "100%", background: "#04060d", border: "1px solid #1a2540", borderRadius: 5, padding: "6px 8px", color: "#c8ccd4", fontSize: 9, fontFamily: "inherit" };
  const L = { fontSize: 8, color: "#4a5568", letterSpacing: 1, marginBottom: 4, display: "block" };

  return (
    <ToolTerminal
      toolId="jwt"
      title="JWT ANALYZER"
      icon="🔐"
      color="#bf5af2"
      endpoint="/api/tools/jwt"
      buildBody={() => token.trim() ? { token: token.trim(), mode, wordlist } : null}
      onResult={onResult}
      renderControls={running => (
        <>
          <label style={L}>JWT TOKEN</label>
          <textarea value={token} onChange={e => setToken(e.target.value)} rows={3} disabled={running} placeholder="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..." style={{ ...S, resize: "vertical", lineHeight: 1.4 }} />
          <label style={{ ...L, marginTop: 8 }}>MODO</label>
          {MODES.map(m => (
            <label key={m.id} style={{ display: "flex", alignItems: "center", gap: 6, marginBottom: 4, cursor: "pointer" }}>
              <input type="radio" name="mode" value={m.id} checked={mode === m.id} onChange={() => setMode(m.id)} disabled={running} />
              <span style={{ fontSize: 9, color: mode === m.id ? "#bf5af2" : "#8e8e93" }}>{m.label}</span>
            </label>
          ))}
          {mode === "bruteforce" && (
            <>
              <label style={{ ...L, marginTop: 8 }}>WORDLIST</label>
              <input value={wordlist} onChange={e => setWordlist(e.target.value)} disabled={running} style={S} />
            </>
          )}
        </>
      )}
    />
  );
}
```

- [ ] **Step 2: Commit**

```bash
git add netscope/src/pages/JWTAnalyzer.jsx
git commit -m "feat: add JWTAnalyzer with decode/none-attack/bruteforce modes"
```

---

## Task 17: Create HashCracker.jsx

**Files:**
- Create: `netscope/src/pages/HashCracker.jsx`

- [ ] **Step 1: Create the file**

```jsx
import { useState, useEffect } from "react";
import ToolTerminal from "../components/ToolTerminal.jsx";
import { useWorkspace } from "../context/WorkspaceContext.jsx";

export default function HashCracker() {
  const [hash,     setHash]     = useState("");
  const [wordlist, setWordlist] = useState("/opt/wordlists/rockyou.txt");
  const { pendingAction, setPendingAction, addCred } = useWorkspace();

  useEffect(() => {
    if (pendingAction?.toolId === "hash") {
      const d = pendingAction.data;
      if (d?.value) setHash(d.value);
      setPendingAction(null);
    }
  }, [pendingAction, setPendingAction]);

  function onResult(lines) {
    lines.forEach(l => {
      if (l.text.includes("[CRACK] Password:")) {
        const pw = l.text.split(":").slice(1).join(":").trim();
        addCred({ service: "hash", user: hash.slice(0, 16), pass: pw, targetId: "hash" });
      }
    });
  }

  const S = { width: "100%", background: "#04060d", border: "1px solid #1a2540", borderRadius: 5, padding: "6px 8px", color: "#c8ccd4", fontSize: 9, fontFamily: "inherit" };
  const L = { fontSize: 8, color: "#4a5568", letterSpacing: 1, marginBottom: 4, display: "block" };

  return (
    <ToolTerminal
      toolId="hash"
      title="HASH CRACKER"
      icon="🔓"
      color="#0a84ff"
      endpoint="/api/tools/hash"
      buildBody={() => hash.trim() ? { hash: hash.trim(), wordlist } : null}
      onResult={onResult}
      renderControls={running => (
        <>
          <label style={L}>HASH</label>
          <input value={hash} onChange={e => setHash(e.target.value)} placeholder="5f4dcc3b5aa765d61d8327deb882cf99" disabled={running} style={S} />
          <label style={{ ...L, marginTop: 8 }}>WORDLIST</label>
          <input value={wordlist} onChange={e => setWordlist(e.target.value)} disabled={running} style={S} />
          <div style={{ fontSize: 7, color: "#2a3345", marginTop: 8, lineHeight: 1.5 }}>
            Detecta automáticamente: MD5, SHA1, SHA256, SHA512, bcrypt. Password crackeado → Board.
          </div>
        </>
      )}
    />
  );
}
```

- [ ] **Step 2: Commit**

```bash
git add netscope/src/pages/HashCracker.jsx
git commit -m "feat: add HashCracker with auto hash detection and wordlist attack"
```

---

## Task 18: Create EncoderDecoder.jsx

**Files:**
- Create: `netscope/src/pages/EncoderDecoder.jsx`

- [ ] **Step 1: Create the file (100% frontend, no backend)**

```jsx
import { useState } from "react";

const OPS = [
  { id: "b64e",    label: "Base64 Encode",   fn: s => btoa(unescape(encodeURIComponent(s))) },
  { id: "b64d",    label: "Base64 Decode",   fn: s => { try { return decodeURIComponent(escape(atob(s))); } catch { return "Error: base64 inválido"; } } },
  { id: "urle",    label: "URL Encode",      fn: s => encodeURIComponent(s) },
  { id: "urld",    label: "URL Decode",      fn: s => { try { return decodeURIComponent(s); } catch { return "Error"; } } },
  { id: "htmle",   label: "HTML Encode",     fn: s => s.replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;").replace(/'/g,"&#039;") },
  { id: "htmld",   label: "HTML Decode",     fn: s => s.replace(/&amp;/g,"&").replace(/&lt;/g,"<").replace(/&gt;/g,">").replace(/&quot;/g,'"').replace(/&#039;/g,"'") },
  { id: "hexe",    label: "Hex Encode",      fn: s => Array.from(s).map(c=>c.charCodeAt(0).toString(16).padStart(2,"0")).join("") },
  { id: "hexd",    label: "Hex Decode",      fn: s => { try { return s.match(/.{1,2}/g).map(h=>String.fromCharCode(parseInt(h,16))).join(""); } catch { return "Error"; } } },
  { id: "rot13",   label: "ROT13",           fn: s => s.replace(/[a-zA-Z]/g, c => String.fromCharCode(c.charCodeAt(0) + (c.toLowerCase() < 'n' ? 13 : -13))) },
  { id: "jwtd",    label: "JWT Decode",      fn: s => { try { const p=s.split("."); const d=t=>JSON.parse(atob(t.replace(/-/g,"+").replace(/_/g,"/")+"==".slice(0,(4-t.length%4)%4))); return JSON.stringify({header:d(p[0]),payload:d(p[1])},null,2); } catch { return "Error: JWT inválido"; } } },
];

export default function EncoderDecoder() {
  const [input,  setInput]  = useState("");
  const [output, setOutput] = useState("");
  const [op,     setOp]     = useState(OPS[0].id);

  function run() {
    const found = OPS.find(o => o.id === op);
    setOutput(found ? found.fn(input) : "");
  }

  const S = { width: "100%", background: "#04060d", border: "1px solid #1a2540", borderRadius: 5, padding: "8px 10px", color: "#c8ccd4", fontSize: 9, fontFamily: "'IBM Plex Mono',monospace", resize: "vertical" };

  return (
    <div style={{ display: "flex", flexDirection: "column", height: "100%", background: "#060810", fontFamily: "'IBM Plex Mono',monospace" }}>
      <div style={{ height: 44, display: "flex", alignItems: "center", gap: 10, padding: "0 16px", borderBottom: "1px solid #0e1424", flexShrink: 0 }}>
        <span style={{ fontSize: 16 }}>🔄</span>
        <span style={{ fontFamily: "'Orbitron',monospace", fontSize: 11, fontWeight: 900, color: "#32d74b", letterSpacing: 3 }}>ENCODER / DECODER</span>
      </div>

      <div style={{ flex: 1, display: "flex", overflow: "hidden" }}>
        {/* Left — controls */}
        <div style={{ width: 220, borderRight: "1px solid #0e1424", padding: 14, display: "flex", flexDirection: "column", gap: 8, flexShrink: 0, overflowY: "auto" }}>
          <span style={{ fontSize: 8, color: "#4a5568", letterSpacing: 1 }}>OPERACIÓN</span>
          {OPS.map(o => (
            <button key={o.id} onClick={() => setOp(o.id)}
              style={{ padding: "5px 8px", background: op === o.id ? "#32d74b15" : "transparent", border: `1px solid ${op === o.id ? "#32d74b40" : "#1a2540"}`, borderRadius: 4, color: op === o.id ? "#32d74b" : "#8e8e93", fontSize: 8, textAlign: "left", cursor: "pointer", fontFamily: "inherit" }}>
              {o.label}
            </button>
          ))}
          <button onClick={run}
            style={{ marginTop: "auto", padding: "10px", background: "linear-gradient(135deg,#32d74b,#32d74b99)", border: "1px solid #32d74b", borderRadius: 7, color: "#fff", fontSize: 10, fontWeight: 700, letterSpacing: 2, cursor: "pointer", fontFamily: "'Orbitron',monospace" }}>
            ▶ CONVERTIR
          </button>
        </div>

        {/* Right — IO */}
        <div style={{ flex: 1, display: "flex", flexDirection: "column", padding: 14, gap: 10, overflow: "hidden" }}>
          <div style={{ flex: 1, display: "flex", flexDirection: "column" }}>
            <span style={{ fontSize: 8, color: "#4a5568", letterSpacing: 1, marginBottom: 4 }}>INPUT</span>
            <textarea value={input} onChange={e => setInput(e.target.value)} rows={8} placeholder="Texto a convertir..." style={{ ...S, flex: 1 }} />
          </div>
          <div style={{ flex: 1, display: "flex", flexDirection: "column" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 4 }}>
              <span style={{ fontSize: 8, color: "#4a5568", letterSpacing: 1 }}>OUTPUT</span>
              <button onClick={() => navigator.clipboard.writeText(output)}
                style={{ fontSize: 7, padding: "2px 8px", background: "#0a84ff10", border: "1px solid #0a84ff30", borderRadius: 3, color: "#0a84ff", cursor: "pointer" }}>
                COPIAR
              </button>
            </div>
            <textarea value={output} readOnly rows={8} style={{ ...S, flex: 1, color: "#32d74b" }} />
          </div>
        </div>
      </div>
    </div>
  );
}
```

- [ ] **Step 2: Commit**

```bash
git add netscope/src/pages/EncoderDecoder.jsx
git commit -m "feat: add EncoderDecoder — Base64/URL/HTML/Hex/ROT13/JWT, 100% frontend"
```

---

## Task 19: Create HTTPRepeater.jsx

**Files:**
- Create: `netscope/src/pages/HTTPRepeater.jsx`

- [ ] **Step 1: Create the file**

```jsx
import { useState, useEffect } from "react";
import { useWorkspace } from "../context/WorkspaceContext.jsx";

const AI = "http://localhost:7860";
const METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

export default function HTTPRepeater() {
  const [method,   setMethod]   = useState("GET");
  const [url,      setUrl]      = useState("");
  const [headers,  setHeaders]  = useState("Content-Type: application/json\nUser-Agent: H4CK-OS/1.0");
  const [body,     setBody]     = useState("");
  const [loading,  setLoading]  = useState(false);
  const [response, setResponse] = useState(null);
  const [history,  setHistory]  = useState(() => { try { return JSON.parse(localStorage.getItem("h4ck_repeater_hist") || "[]"); } catch { return []; } });
  const { pendingAction, setPendingAction } = useWorkspace();

  useEffect(() => {
    if (pendingAction?.toolId === "repeater") {
      const d = pendingAction.data;
      if (d?.value) setUrl(d.value);
      setPendingAction(null);
    }
  }, [pendingAction, setPendingAction]);

  function parseHeaders(raw) {
    const obj = {};
    raw.split("\n").forEach(line => {
      const idx = line.indexOf(":");
      if (idx > 0) obj[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
    });
    return obj;
  }

  async function send() {
    if (!url.trim() || loading) return;
    setLoading(true);
    setResponse(null);
    try {
      const res = await fetch(`${AI}/api/tools/repeater`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ method, url: url.trim(), headers: parseHeaders(headers), body, follow_redirects: true }),
      });
      const data = await res.json();
      setResponse(data);
      const entry = { ts: Date.now(), method, url: url.trim(), status: data.status_code };
      const newHist = [entry, ...history].slice(0, 20);
      setHistory(newHist);
      localStorage.setItem("h4ck_repeater_hist", JSON.stringify(newHist));
    } catch (e) {
      setResponse({ error: e.message });
    } finally {
      setLoading(false);
    }
  }

  const statusColor = s => !s ? "#4a5568" : s < 300 ? "#32d74b" : s < 400 ? "#ffd60a" : s < 500 ? "#ff9f0a" : "#ff2d55";
  const S = { width: "100%", background: "#04060d", border: "1px solid #1a2540", borderRadius: 5, padding: "6px 8px", color: "#c8ccd4", fontSize: 9, fontFamily: "'IBM Plex Mono',monospace", resize: "vertical" };
  const L = { fontSize: 8, color: "#4a5568", letterSpacing: 1, marginBottom: 4, display: "block" };

  return (
    <div style={{ display: "flex", flexDirection: "column", height: "100%", background: "#060810", fontFamily: "'IBM Plex Mono',monospace" }}>
      <div style={{ height: 44, display: "flex", alignItems: "center", gap: 10, padding: "0 16px", borderBottom: "1px solid #0e1424", flexShrink: 0 }}>
        <span style={{ fontSize: 16 }}>↩</span>
        <span style={{ fontFamily: "'Orbitron',monospace", fontSize: 11, fontWeight: 900, color: "#ffd60a", letterSpacing: 3 }}>HTTP REPEATER</span>
      </div>

      <div style={{ flex: 1, display: "flex", overflow: "hidden" }}>
        {/* Left — Request builder */}
        <div style={{ width: 360, borderRight: "1px solid #0e1424", display: "flex", flexDirection: "column", padding: 14, gap: 8, flexShrink: 0, overflowY: "auto" }}>
          <div style={{ display: "flex", gap: 6 }}>
            <select value={method} onChange={e => setMethod(e.target.value)}
              style={{ ...S, width: 90 }}>
              {METHODS.map(m => <option key={m}>{m}</option>)}
            </select>
            <input value={url} onChange={e => setUrl(e.target.value)} placeholder="https://target.com/api/endpoint"
              style={{ ...S, flex: 1 }} onKeyDown={e => e.key === "Enter" && send()} />
          </div>
          <label style={L}>HEADERS</label>
          <textarea value={headers} onChange={e => setHeaders(e.target.value)} rows={4} style={S} />
          <label style={L}>BODY</label>
          <textarea value={body} onChange={e => setBody(e.target.value)} rows={6} placeholder='{"key":"value"}' style={S} />
          <button onClick={send} disabled={loading}
            style={{ padding: "10px", background: loading ? "#1a2540" : "linear-gradient(135deg,#ffd60a,#ffd60a99)", border: "1px solid #ffd60a", borderRadius: 7, color: loading ? "#4a5568" : "#060810", fontSize: 10, fontWeight: 700, letterSpacing: 2, cursor: loading ? "not-allowed" : "pointer", fontFamily: "'Orbitron',monospace" }}>
            {loading ? "ENVIANDO..." : "▶ SEND"}
          </button>

          {history.length > 0 && (
            <>
              <span style={{ ...L, marginTop: 8 }}>HISTORIAL</span>
              {history.map((h, i) => (
                <button key={i} onClick={() => setUrl(h.url)}
                  style={{ padding: "4px 6px", background: "transparent", border: "1px solid #1a2540", borderRadius: 4, color: "#8e8e93", fontSize: 8, textAlign: "left", cursor: "pointer", fontFamily: "inherit" }}>
                  <span style={{ color: statusColor(h.status) }}>{h.status}</span> {h.method} {h.url.slice(0, 35)}
                </button>
              ))}
            </>
          )}
        </div>

        {/* Right — Response */}
        <div style={{ flex: 1, display: "flex", flexDirection: "column", padding: 14, gap: 8, overflow: "hidden" }}>
          {!response && !loading && (
            <div style={{ flex: 1, display: "flex", alignItems: "center", justifyContent: "center", opacity: 0.15, flexDirection: "column", gap: 8 }}>
              <div style={{ fontSize: 32, color: "#ffd60a" }}>↩</div>
              <div style={{ fontSize: 8, color: "#4a5568", letterSpacing: 2 }}>ESPERANDO REQUEST</div>
            </div>
          )}
          {response && !response.error && (
            <>
              <div style={{ display: "flex", gap: 8, alignItems: "center", flexShrink: 0 }}>
                <span style={{ fontSize: 16, fontWeight: 900, color: statusColor(response.status_code) }}>{response.status_code}</span>
                <span style={{ fontSize: 8, color: "#4a5568" }}>{response.time_ms}ms</span>
                <span style={{ fontSize: 8, color: "#4a5568", flex: 1, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{response.url}</span>
              </div>
              <div style={{ overflowY: "auto", flex: 1 }}>
                <div style={{ fontSize: 8, color: "#4a5568", letterSpacing: 1, marginBottom: 6 }}>HEADERS</div>
                {Object.entries(response.headers || {}).map(([k, v]) => (
                  <div key={k} style={{ fontSize: 8, color: "#6a7585", marginBottom: 2 }}>
                    <span style={{ color: "#0a84ff" }}>{k}</span>: {v}
                  </div>
                ))}
                <div style={{ fontSize: 8, color: "#4a5568", letterSpacing: 1, marginTop: 12, marginBottom: 6 }}>BODY</div>
                <pre style={{ fontSize: 8, color: "#c8ccd4", lineHeight: 1.6, whiteSpace: "pre-wrap", wordBreak: "break-all", background: "#02040a", padding: 10, borderRadius: 4 }}>
                  {response.body}
                </pre>
              </div>
            </>
          )}
          {response?.error && (
            <div style={{ color: "#ff2d55", fontSize: 9 }}>[ERR] {response.error}</div>
          )}
        </div>
      </div>
    </div>
  );
}
```

- [ ] **Step 2: Commit**

```bash
git add netscope/src/pages/HTTPRepeater.jsx
git commit -m "feat: add HTTPRepeater — custom HTTP requests with history and response view"
```

---

## Task 20: Create APIFuzzer.jsx

**Files:**
- Create: `netscope/src/pages/APIFuzzer.jsx`

- [ ] **Step 1: Create the file**

```jsx
import { useState, useEffect } from "react";
import ToolTerminal from "../components/ToolTerminal.jsx";
import { useWorkspace } from "../context/WorkspaceContext.jsx";

export default function APIFuzzer() {
  const [baseUrl,  setBaseUrl]  = useState("");
  const [wordlist, setWordlist] = useState("/opt/wordlists/api-endpoints.txt");
  const [methods,  setMethods]  = useState(["GET"]);
  const { pendingAction, setPendingAction, addFinding } = useWorkspace();

  useEffect(() => {
    if (pendingAction?.toolId === "apifuzz") {
      const d = pendingAction.data;
      if (d?.value) setBaseUrl(d.value.startsWith("http") ? d.value : `http://${d.value}`);
      setPendingAction(null);
    }
  }, [pendingAction, setPendingAction]);

  function toggleMethod(m) {
    setMethods(prev => prev.includes(m) ? prev.filter(x => x !== m) : [...prev, m]);
  }

  function onResult(lines) {
    lines.forEach(l => {
      const m = l.text.match(/\[(FOUND|AUTH|ERR5xx|REDIR)\]\s+(\d+)\s+\w+\s+(https?:\/\/\S+)/);
      if (m) {
        const [, tag, status, url] = m;
        const severity = tag === "ERR5xx" ? "high" : tag === "FOUND" ? "medium" : "low";
        addFinding({ targetId: baseUrl, type: "api-endpoint", url, detail: `HTTP ${status}`, severity });
      }
    });
  }

  const S = { width: "100%", background: "#04060d", border: "1px solid #1a2540", borderRadius: 5, padding: "6px 8px", color: "#c8ccd4", fontSize: 9, fontFamily: "inherit" };
  const L = { fontSize: 8, color: "#4a5568", letterSpacing: 1, marginBottom: 4, display: "block" };

  return (
    <ToolTerminal
      toolId="apifuzz"
      title="API FUZZER"
      icon="🕸"
      color="#ff2d55"
      endpoint="/api/tools/apifuzz"
      buildBody={() => baseUrl.trim() && methods.length > 0 ? { base_url: baseUrl.trim(), wordlist, methods } : null}
      onResult={onResult}
      renderControls={running => (
        <>
          <label style={L}>BASE URL</label>
          <input value={baseUrl} onChange={e => setBaseUrl(e.target.value)} placeholder="http://target.com" disabled={running} style={S} />
          <label style={{ ...L, marginTop: 8 }}>WORDLIST</label>
          <input value={wordlist} onChange={e => setWordlist(e.target.value)} disabled={running} style={S} />
          <label style={{ ...L, marginTop: 8 }}>MÉTODOS</label>
          {["GET", "POST", "PUT", "DELETE"].map(m => (
            <label key={m} style={{ display: "flex", alignItems: "center", gap: 6, marginBottom: 4, cursor: "pointer" }}>
              <input type="checkbox" checked={methods.includes(m)} onChange={() => toggleMethod(m)} disabled={running} />
              <span style={{ fontSize: 9, color: methods.includes(m) ? "#ff2d55" : "#8e8e93" }}>{m}</span>
            </label>
          ))}
          <div style={{ fontSize: 7, color: "#2a3345", marginTop: 8 }}>
            Endpoints 200/403/500 → Board automáticamente.
          </div>
        </>
      )}
    />
  );
}
```

- [ ] **Step 2: Commit**

```bash
git add netscope/src/pages/APIFuzzer.jsx
git commit -m "feat: add APIFuzzer — endpoint enumeration with board finding capture"
```

---

## Task 21: Register all 7 new tools in App.jsx + TOOLS array

**Files:**
- Modify: `netscope/src/App.jsx`

- [ ] **Step 1: Add imports and TOOLS entries**

Replace the imports block and TOOLS array with:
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
import XSSTester      from "./pages/XSSTester.jsx";
import SSRFChecker    from "./pages/SSRFChecker.jsx";
import JWTAnalyzer    from "./pages/JWTAnalyzer.jsx";
import HashCracker    from "./pages/HashCracker.jsx";
import EncoderDecoder from "./pages/EncoderDecoder.jsx";
import HTTPRepeater   from "./pages/HTTPRepeater.jsx";
import APIFuzzer      from "./pages/APIFuzzer.jsx";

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
  { id: "xss",         C: XSSTester      },
  { id: "ssrf",        C: SSRFChecker    },
  { id: "jwt",         C: JWTAnalyzer    },
  { id: "hash",        C: HashCracker    },
  { id: "encoder",     C: EncoderDecoder },
  { id: "repeater",    C: HTTPRepeater   },
  { id: "apifuzz",     C: APIFuzzer      },
];
```

The rest of App.jsx (the `App` function) stays unchanged.

- [ ] **Step 2: Run dev server and verify all 7 new pages render**

```bash
cd H4CK-OS/netscope && npm run dev
```
Click each new tool in the sidebar — each should render its UI (not a stub).

- [ ] **Step 3: Commit**

```bash
git add netscope/src/App.jsx
git commit -m "feat: register 7 new tools in App.jsx TOOLS array"
```

---

## Task 22: Create wordlists/api-endpoints.txt

**Files:**
- Create: `H4CK-OS/wordlists/api-endpoints.txt`

- [ ] **Step 1: Create the wordlist**

Create `H4CK-OS/wordlists/api-endpoints.txt` with these lines (one path per line, no leading slash):

```
api
api/v1
api/v2
api/v3
admin
admin/login
admin/dashboard
admin/users
admin/config
dashboard
login
logout
register
signup
profile
account
settings
config
configuration
users
user
me
health
healthz
ping
status
version
info
metrics
debug
docs
documentation
swagger
swagger.json
swagger-ui.html
openapi.json
openapi.yaml
api-docs
graphql
graphiql
playground
upload
uploads
files
download
export
import
backup
logs
log
error
errors
test
tests
dev
development
staging
internal
private
secret
token
tokens
oauth
oauth2
auth
authentication
authorization
verify
validate
reset
forgot
password
change-password
2fa
otp
webhook
webhooks
callback
notify
notifications
search
find
query
filter
list
all
bulk
batch
jobs
tasks
queue
events
reports
analytics
stats
statistics
data
database
db
schema
tables
seed
migrate
migrations
env
environment
.env
.git
.gitignore
phpinfo.php
info.php
wp-admin
wp-login.php
wp-json
xmlrpc.php
server-status
server-info
actuator
actuator/health
actuator/env
actuator/metrics
actuator/info
actuator/beans
console
rails/info/properties
sidekiq
resque
flower
celery
kibana
elasticsearch
_cat/indices
_cluster/health
solr/admin
phpmyadmin
adminer.php
manager
manager/html
host-manager
jmx-console
web-console
hawtio
api/swagger
api/health
api/status
api/ping
api/users
api/admin
api/auth
api/login
api/register
api/config
api/settings
api/debug
api/test
v1/users
v1/admin
v1/auth
v1/config
v2/users
v2/admin
```

- [ ] **Step 2: Copy the wordlist into Docker container (if already running)**

```bash
docker cp H4CK-OS/wordlists/api-endpoints.txt leymaken_api:/opt/wordlists/api-endpoints.txt
```
(Skip if not running; it will be included on next `docker compose build`.)

- [ ] **Step 3: Commit**

```bash
git add H4CK-OS/wordlists/api-endpoints.txt
git commit -m "feat: add api-endpoints.txt wordlist for API Fuzzer"
```

---

## Task 23: Update Dockerfile

**Files:**
- Modify: `core/Dockerfile`

- [ ] **Step 1: Read the current Dockerfile**

Open `core/Dockerfile` and find the `RUN apt-get` or `RUN pip install` section.

- [ ] **Step 2: Add passlib and wordlist setup**

Add after existing RUN commands:
```dockerfile
RUN pip install passlib[bcrypt]
RUN mkdir -p /opt/wordlists
COPY ../wordlists/api-endpoints.txt /opt/wordlists/api-endpoints.txt
```

Note: `rockyou.txt` must be mounted via `docker-compose.yml` volume (too large for image):
```yaml
# In docker-compose.yml, under core service volumes:
- /path/to/rockyou.txt:/opt/wordlists/rockyou.txt:ro
```

- [ ] **Step 3: Rebuild the container**

```bash
docker compose build core && docker compose up -d --force-recreate core
```

- [ ] **Step 4: Verify passlib is available**

```bash
docker exec <core_container> python3 -c "from passlib.hash import bcrypt; print('OK')"
```
Expected: `OK`

- [ ] **Step 5: Commit**

```bash
git add core/Dockerfile
git commit -m "chore: add passlib[bcrypt] to Dockerfile and wordlists setup"
```

---

## Self-Review Checklist

- [x] WorkspaceContext: ports/cves/creds/findings + pendingAction + localStorage — Task 1
- [x] BoardButton component with Send to mapping — Task 2
- [x] TargetBoard drawer with 6 tabs — Task 3
- [x] OSShell: board mounted, 7 PAGES entries — Task 4
- [x] 5 stub tools fully implemented: VulnScanner, DirFuzzer, BruteForce, SQLiTester, PayloadGen — Tasks 5-9
- [x] NetScopeApp auto-pushes scan results to board — Task 10
- [x] WebRecon subdomain board button — Task 11
- [x] BreachScope breach board button — Task 12
- [x] 6 backend endpoints: XSS, SSRF/CORS, JWT, Hash, Repeater, APIFuzz — Task 13
- [x] 7 new frontend tools — Tasks 14-20
- [x] App.jsx updated with all 20 tools — Task 21
- [x] api-endpoints.txt wordlist — Task 22
- [x] Dockerfile updated — Task 23

**Type consistency check:**
- `addTarget` accepts `{ value, type, addedFrom }` — used consistently in Task 10 and BoardButton
- `addPort` accepts `{ targetId, port, service, state, protocol }` — consistent
- `addCve` accepts `{ targetId, cveId, cvss, description, msfModule }` — consistent
- `addCred` accepts `{ service, user, pass, targetId, valid? }` — consistent
- `addFinding` accepts `{ targetId, type, url, detail, severity }` — consistent
- `launchTool(toolId, data)` — data is an object with `value` or `host` field — consistent
- `pendingAction.toolId` — each tool checks its own id string — consistent
