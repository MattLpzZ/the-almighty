import { useState } from "react";
import { useWorkspace } from "../context/WorkspaceContext.jsx";

const TABS = ["Targets", "Ports", "CVEs", "Creds", "Findings", "Sessions"];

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
