import { useState, useEffect } from "react";
import ToolTerminal from "../components/ToolTerminal.jsx";
import { useWorkspace } from "../context/WorkspaceContext.jsx";

const PROTOCOLS = ["ssh", "ftp", "http-post-form", "mysql", "rdp", "telnet", "smtp", "pop3", "mssql", "vnc"];
const PORT_MAP = { ssh: "22", ftp: "21", mysql: "3306", rdp: "3389", telnet: "23", smtp: "25", mssql: "1433", vnc: "5900" };

export default function BruteForce() {
  const [host,  setHost]  = useState("");
  const [proto, setProto] = useState("ssh");
  const [port,  setPort]  = useState("22");
  const [user,  setUser]  = useState("admin");
  const [passwords, setPasswords] = useState("");
  const { pendingAction, setPendingAction, addCred, activeTarget } = useWorkspace();

  useEffect(() => {
    if (pendingAction?.toolId === "bruteforce") {
      const d = pendingAction.data;
      if (d?.value || d?.host) setHost(d.value || d.host);
      if (d?.port) setPort(String(d.port));
      if (d?.service) { setProto(d.service.toLowerCase()); setPort(PORT_MAP[d.service.toLowerCase()] || String(d.port) || "22"); }
      setPendingAction(null);
    }
  }, [pendingAction, setPendingAction]);

  useEffect(() => {
    if (activeTarget && !host) setHost(activeTarget);
  }, [activeTarget]);

  function onResult(lines) {
    lines.forEach(l => {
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
      docsUrl="https://github.com/vanhauser-thc/thc-hydra"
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
