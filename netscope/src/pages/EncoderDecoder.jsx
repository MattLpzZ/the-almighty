import { useState } from "react";

const OPS = [
  { id: "b64e",  label: "Base64 Encode",  fn: s => btoa(unescape(encodeURIComponent(s))) },
  { id: "b64d",  label: "Base64 Decode",  fn: s => { try { return decodeURIComponent(escape(atob(s))); } catch { return "Error: base64 inválido"; } } },
  { id: "urle",  label: "URL Encode",     fn: s => encodeURIComponent(s) },
  { id: "urld",  label: "URL Decode",     fn: s => { try { return decodeURIComponent(s); } catch { return "Error"; } } },
  { id: "htmle", label: "HTML Encode",    fn: s => s.replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;").replace(/'/g,"&#039;") },
  { id: "htmld", label: "HTML Decode",    fn: s => s.replace(/&amp;/g,"&").replace(/&lt;/g,"<").replace(/&gt;/g,">").replace(/&quot;/g,'"').replace(/&#039;/g,"'") },
  { id: "hexe",  label: "Hex Encode",     fn: s => Array.from(s).map(c=>c.charCodeAt(0).toString(16).padStart(2,"0")).join("") },
  { id: "hexd",  label: "Hex Decode",     fn: s => { try { return s.match(/.{1,2}/g).map(h=>String.fromCharCode(parseInt(h,16))).join(""); } catch { return "Error"; } } },
  { id: "rot13", label: "ROT13",          fn: s => s.replace(/[a-zA-Z]/g, c => String.fromCharCode(c.charCodeAt(0) + (c.toLowerCase() < 'n' ? 13 : -13))) },
  { id: "jwtd",  label: "JWT Decode",     fn: s => { try { const p=s.split("."); const d=t=>{const pad="==".slice(0,(4-t.length%4)%4);return JSON.parse(atob(t.replace(/-/g,"+").replace(/_/g,"/")+pad));}; return JSON.stringify({header:d(p[0]),payload:d(p[1])},null,2); } catch { return "Error: JWT inválido"; } } },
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
        <a href="https://gchq.github.io/CyberChef/" target="_blank" rel="noopener noreferrer"
          style={{ fontSize: 7, padding: "2px 8px", background: "#0a84ff10", border: "1px solid #0a84ff30", borderRadius: 3, color: "#0a84ff", textDecoration: "none", letterSpacing: 0.5, fontFamily: "inherit" }}>
          📚 CyberChef
        </a>
      </div>

      <div style={{ flex: 1, display: "flex", overflow: "hidden" }}>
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
