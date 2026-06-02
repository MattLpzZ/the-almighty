import { useRef, useEffect } from "react";

export default function Terminal({ lines, scanning }) {
  const ref = useRef(null);
  useEffect(() => { if (ref.current) ref.current.scrollTop = ref.current.scrollHeight; }, [lines]);
  return (
    <div ref={ref} style={{ background: "#04060c", border: "1px solid #12182a", borderRadius: 8, padding: 10, height: "100%", minHeight: 120, overflowY: "auto", fontSize: 10, lineHeight: 1.8, fontFamily: "'IBM Plex Mono','JetBrains Mono',monospace", position: "relative" }}>
      <div style={{ position: "absolute", top: 6, right: 8, display: "flex", gap: 4 }}>
        <span style={{ width: 7, height: 7, borderRadius: "50%", background: "#ff5f57" }} />
        <span style={{ width: 7, height: 7, borderRadius: "50%", background: "#febc2e" }} />
        <span style={{ width: 7, height: 7, borderRadius: "50%", background: "#28c840" }} />
      </div>
      {lines.map((l, i) => (
        <div key={i} style={{
          color: l.startsWith("[+]") ? "#32d74b"
            : l.startsWith("[!]") || l.startsWith("[VULN]") ? "#ff2d55"
            : l.startsWith("$") ? "#bf5af2"
            : l.startsWith("[*]") ? "#0a84ff"
            : l.startsWith("[HONEY]") ? "#ffd60a"
            : "#4a5568"
        }}>{l}</div>
      ))}
      {scanning && <span style={{ color: "#32d74b", animation: "blink 1s step-end infinite" }}>▌</span>}
    </div>
  );
}
