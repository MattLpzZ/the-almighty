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
      docsUrl="https://hashcat.net/wiki/"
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
