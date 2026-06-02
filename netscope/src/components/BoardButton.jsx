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
