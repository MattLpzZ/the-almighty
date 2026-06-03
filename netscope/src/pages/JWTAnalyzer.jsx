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
      docsUrl="https://jwt.io/introduction"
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
