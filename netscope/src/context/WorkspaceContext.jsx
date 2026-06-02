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
