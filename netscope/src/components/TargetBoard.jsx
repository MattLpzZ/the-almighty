import { useState } from "react";
import { useWorkspace } from "../context/WorkspaceContext.jsx";

const TABS = ["Targets", "Ports", "CVEs", "Findings"];

function Row({ label, sub, badge, badgeColor, onRemove, sendOptions = [] }) {
  const [open, setOpen] = useState(false);
  return (
    <div style={{ padding: "6px 10px", borderBottom: "1px solid #0a0e18", display: "flex", alignItems: "center", gap: 6 }}>
      <div style={{ flex: 1, minWidth: 0 }}>
        <div style={{ fontSize: 9, color: "#c8ccd4", fontWeight: 600, whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>{label}</div>
        {sub && <div style={{ fontSize: 7, color: "#4a5568", marginTop: 1 }}>{sub}</div>}
      </div>
      {badge && (
        <span style={{ fontSize: 6, padding: "1px 5px", borderRadius: 3, background: `${badgeColor || "#4a5568"}18`, border: `1px solid ${badgeColor || "#4a5568"}30`, color: badgeColor || "#4a5568", fontWeight: 700, letterSpacing: 0.5, flexShrink: 0 }}>
          {badge}
        </span>
      )}
      <div style={{ display: "flex", gap: 3, position: "relative", flexShrink: 0 }}>
        {sendOptions.length > 0 && (
          <>
            <button onClick={() => setOpen(v => !v)}
              style={{ fontSize: 7, padding: "2px 6px", background: "#0a84ff10", border: "1px solid #0a84ff30", borderRadius: 3, color: "#0a84ff", cursor: "pointer" }}>
              →
            </button>
            {open && (
              <div style={{ position: "absolute", bottom: "100%", right: 0, zIndex: 300, background: "#080c14", border: "1px solid #1a2540", borderRadius: 6, overflow: "hidden", minWidth: 140, marginBottom: 2 }}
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

const SEV_COLOR = { critical: "#ff2d55", high: "#ff9f0a", medium: "#ffd60a", low: "#32d74b" };

export default function TargetBoard() {
  const {
    boardOpen, setBoardOpen,
    targets, ports, cves, findings,
    removeItem, clearBoard, launchTool, setActiveTarget,
  } = useWorkspace();

  const [tab, setTab] = useState(0);

  const counts = [targets.length, ports.length, cves.length, findings.length];
  const total = counts.reduce((a, b) => a + b, 0);

  if (!boardOpen) {
    return (
      <button onClick={() => setBoardOpen(true)}
        title="Expediente"
        style={{ position: "fixed", right: 8, top: 12, zIndex: 200, width: 32, height: 32, borderRadius: 8, background: "#04060d", border: `1px solid ${total > 0 ? "#32d74b40" : "#1a2540"}`, color: total > 0 ? "#32d74b" : "#4a5568", fontSize: 12, cursor: "pointer", display: "flex", alignItems: "center", justifyContent: "center", flexDirection: "column" }}>
        ◎
        {total > 0 && <span style={{ fontSize: 6, color: "#32d74b" }}>{total}</span>}
      </button>
    );
  }

  return (
    <aside style={{ width: 280, minWidth: 280, flexShrink: 0, background: "#04060d", borderLeft: "1px solid #0b0f1a", display: "flex", flexDirection: "column", overflow: "hidden", zIndex: 50 }}>
      {/* Header */}
      <div style={{ padding: "10px 12px", borderBottom: "1px solid #0b0f1a", display: "flex", alignItems: "center", gap: 8 }}>
        <span style={{ fontFamily: "'Orbitron',monospace", fontSize: 9, fontWeight: 900, color: "#32d74b", letterSpacing: 2, flex: 1 }}>EXPEDIENTE</span>
        {total > 0 && (
          <span style={{ fontSize: 7, color: "#32d74b", background: "#32d74b14", border: "1px solid #32d74b30", borderRadius: 3, padding: "1px 6px" }}>{total} items</span>
        )}
        <button onClick={clearBoard} style={{ fontSize: 7, padding: "2px 7px", background: "#ff2d5510", border: "1px solid #ff2d5530", borderRadius: 3, color: "#ff2d5580", cursor: "pointer" }}>LIMPIAR</button>
        <button onClick={() => setBoardOpen(false)} style={{ fontSize: 12, background: "transparent", border: "none", color: "#4a5568", cursor: "pointer" }}>✕</button>
      </div>

      {/* Tabs */}
      <div style={{ display: "flex", borderBottom: "1px solid #0b0f1a", flexShrink: 0 }}>
        {TABS.map((t, i) => (
          <button key={t} onClick={() => setTab(i)}
            style={{ flex: 1, padding: "6px 0", background: "transparent", border: "none", borderBottom: tab === i ? "2px solid #32d74b" : "2px solid transparent", color: tab === i ? "#32d74b" : "#3a4555", fontSize: 7, cursor: "pointer", fontFamily: "inherit", letterSpacing: 0.5 }}>
            {t}{counts[i] > 0 ? ` (${counts[i]})` : ""}
          </button>
        ))}
      </div>

      {/* Content */}
      <div style={{ flex: 1, overflowY: "auto" }}>

        {/* TARGETS */}
        {tab === 0 && (
          <>
            {targets.length === 0 && <Empty text="Sin targets registrados" />}
            {targets.map(t => (
              <Row key={t.id}
                label={t.value}
                sub={`${t.type} · desde ${t.addedFrom}`}
                onRemove={() => removeItem("target", t.id)}
                sendOptions={[
                  { id: "active",  label: "Establecer como activo", action: () => setActiveTarget(t.value) },
                  { id: "netscope",label: "→ NetScope",             action: () => launchTool("netscope", t) },
                  { id: "mission", label: "→ Mission Panel",        action: () => launchTool("mission", t) },
                  { id: "payment", label: "→ Payment Checker",      action: () => launchTool("payment", t) },
                  { id: "repeater",label: "→ HTTP Repeater",        action: () => launchTool("repeater", t) },
                ]}
              />
            ))}
          </>
        )}

        {/* PORTS */}
        {tab === 1 && (
          <>
            {ports.length === 0 && <Empty text="Sin puertos registrados" />}
            {ports.map(p => (
              <Row key={p.id}
                label={`${p.port}/${p.service}`}
                sub={p.targetId}
                badge={p.risk?.toUpperCase()}
                badgeColor={p.risk === "critical" ? "#ff2d55" : p.risk === "high" ? "#ff9f0a" : "#4a5568"}
                onRemove={() => removeItem("port", p.id)}
                sendOptions={[
                  { id: "repeater", label: "→ HTTP Repeater", action: () => launchTool("repeater", { value: `http://${p.targetId}:${p.port}` }) },
                  { id: "netscope", label: "→ NetScope",      action: () => launchTool("netscope", { value: p.targetId }) },
                ]}
              />
            ))}
          </>
        )}

        {/* CVEs */}
        {tab === 2 && (
          <>
            {cves.length === 0 && <Empty text="Sin CVEs registrados" />}
            {cves.map(c => (
              <Row key={c.id}
                label={c.cveId}
                sub={c.targetId}
                badge={`CVSS ${c.cvss || "?"}`}
                badgeColor={c.cvss >= 9 ? "#ff2d55" : c.cvss >= 7 ? "#ff9f0a" : "#ffd60a"}
                onRemove={() => removeItem("cve", c.id)}
                sendOptions={[
                  { id: "leads", label: "→ Lead Hunter", action: () => launchTool("leads", { value: c.targetId }) },
                  { id: "pitch", label: "→ Pitch Generator", action: () => launchTool("pitch", { cveId: c.cveId, targetId: c.targetId }) },
                ]}
              />
            ))}
          </>
        )}

        {/* FINDINGS */}
        {tab === 3 && (
          <>
            {findings.length === 0 && <Empty text="Sin hallazgos registrados" />}
            {findings.map(f => (
              <Row key={f.id}
                label={f.detail || f.url || f.type}
                sub={`[${f.type || "finding"}]${f.target ? ` · ${f.target}` : ""}`}
                badge={(f.severity || "").toUpperCase()}
                badgeColor={SEV_COLOR[f.severity] || "#4a5568"}
                onRemove={() => removeItem("finding", f.id)}
                sendOptions={[
                  { id: "repeater", label: "→ HTTP Repeater",    action: () => launchTool("repeater", { value: f.url || "" }) },
                  { id: "pitch",    label: "→ Pitch Generator",  action: () => launchTool("pitch", { finding: f }) },
                ]}
              />
            ))}
          </>
        )}
      </div>

      {/* Footer summary */}
      {total > 0 && (
        <div style={{ padding: "8px 12px", borderTop: "1px solid #0b0f1a", display: "flex", gap: 8, flexWrap: "wrap" }}>
          {findings.filter(f => f.severity === "critical").length > 0 && (
            <span style={{ fontSize: 7, color: "#ff2d55" }}>{findings.filter(f => f.severity === "critical").length} críticos</span>
          )}
          {findings.filter(f => f.severity === "high").length > 0 && (
            <span style={{ fontSize: 7, color: "#ff9f0a" }}>{findings.filter(f => f.severity === "high").length} altos</span>
          )}
          <button
            onClick={() => launchTool("pitch", {})}
            style={{ marginLeft: "auto", fontSize: 7, padding: "2px 8px", background: "#bf5af214", border: "1px solid #bf5af230", borderRadius: 3, color: "#bf5af2", cursor: "pointer" }}>
            GENERAR PITCH
          </button>
        </div>
      )}
    </aside>
  );
}

function Empty({ text }) {
  return <div style={{ padding: 20, textAlign: "center", color: "#2a3345", fontSize: 9 }}>{text}</div>;
}
