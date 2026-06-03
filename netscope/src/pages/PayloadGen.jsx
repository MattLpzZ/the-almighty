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

  useEffect(() => {
    if (activeTarget && !lhost && !activeTarget.startsWith("http")) setLhost(activeTarget);
  }, [activeTarget]);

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
      docsUrl="https://docs.metasploit.com/docs/using-metasploit/basics/how-to-use-msfvenom.html"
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
