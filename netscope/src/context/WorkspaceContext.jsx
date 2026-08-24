import { createContext, useContext, useState, useCallback, useEffect } from "react";

const WorkspaceContext = createContext(null);

function loadBoard() {
  try { return JSON.parse(localStorage.getItem("h4ck_board") || "{}"); } catch { return {}; }
}

export function WorkspaceProvider({ children }) {
  const saved = loadBoard();

  const [activeTarget,   setActiveTargetState] = useState("");
  const [targets,        setTargets]           = useState(saved.targets  || []);
  const [ports,          setPorts]             = useState(saved.ports    || []);
  const [cves,           setCves]              = useState(saved.cves     || []);
  const [findings,       setFindings]          = useState(saved.findings || []);
  const [events,         setEvents]            = useState([]);
  const [activeToolsMap, setActiveToolsMap]    = useState({});
  const [pendingAction,  setPendingAction]     = useState(null);
  const [boardOpen,      setBoardOpen]         = useState(false);

  useEffect(() => {
    localStorage.setItem("h4ck_board", JSON.stringify({ targets, ports, cves, findings }));
  }, [targets, ports, cves, findings]);

  const addEvent = useCallback((tool, msg, type = "info") => {
    const ev = {
      time: new Date().toLocaleTimeString("es", { hour: "2-digit", minute: "2-digit", second: "2-digit" }),
      tool, msg, type,
    };
    setEvents(prev => [...prev.slice(-49), ev]);
  }, []);

  const setActiveTarget = useCallback((t) => {
    const val = typeof t === "string" ? t : (t?.value || "");
    setActiveTargetState(val);
    if (val) {
      setTargets(prev => prev.some(x => x.value === val) ? prev : [...prev, { id: Date.now(), value: val, type: "domain", addedFrom: "target-bar" }]);
    }
    addEvent("WORKSPACE", `Target activo: ${val}`, "target");
  }, [addEvent]);

  const addTarget = useCallback((item) => {
    const t = typeof item === "string"
      ? { id: Date.now(), value: item, type: "domain", addedFrom: "tool" }
      : { id: Date.now(), ...item };
    setTargets(prev => prev.some(x => x.value === t.value) ? prev : [...prev, t]);
    addEvent("BOARD", `Target: ${t.value}`, "target");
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

  const addFinding = useCallback((item) => {
    const f = { id: Date.now(), ...item };
    setFindings(prev => [...prev, f]);
    addEvent("BOARD", `Hallazgo [${f.severity || f.type}]: ${(f.detail || f.url || "").slice(0, 60)}`, "warn");
  }, [addEvent]);

  const removeItem = useCallback((type, id) => {
    if (type === "target")  setTargets(prev  => prev.filter(x => x.id !== id));
    if (type === "port")    setPorts(prev    => prev.filter(x => x.id !== id));
    if (type === "cve")     setCves(prev     => prev.filter(x => x.id !== id));
    if (type === "finding") setFindings(prev => prev.filter(x => x.id !== id));
  }, []);

  const clearBoard = useCallback(() => {
    setTargets([]); setPorts([]); setCves([]); setFindings([]);
  }, []);

  const setToolActive = useCallback((toolId, active) => {
    setActiveToolsMap(prev => ({ ...prev, [toolId]: active }));
  }, []);

  const launchTool = useCallback((toolId, data) => {
    if (data) {
      const val = typeof data === "string" ? data : data.value || data.host || "";
      if (val) setActiveTargetState(val);
    }
    setPendingAction({ toolId, data });
    window.dispatchEvent(new CustomEvent("h4ck:navigate", { detail: { page: toolId } }));
  }, []);

  return (
    <WorkspaceContext.Provider value={{
      activeTarget, targets, ports, cves, findings,
      events, activeTools: activeToolsMap,
      pendingAction, boardOpen,
      setActiveTarget, addTarget, addPort, addCve, addFinding,
      removeItem, clearBoard, addEvent,
      setToolActive, launchTool,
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
