import { useRef, useEffect } from "react";

export default function AttackFeed({ attacks }) {
  const ref = useRef(null);
  useEffect(() => { if (ref.current) ref.current.scrollTop = ref.current.scrollHeight; }, [attacks]);
  return (
    <div ref={ref} style={{ height: 160, overflowY: "auto", fontSize: 9, lineHeight: 1.9 }}>
      {attacks.slice(-25).map((a, i) => (
        <div key={i} style={{ display: "flex", gap: 6, alignItems: "center", padding: "2px 0", borderBottom: "1px solid #0c1020", animation: "fadeIn .2s" }}>
          <span style={{ color: "#4a5568", whiteSpace: "nowrap", fontSize: 8 }}>{a.time}</span>
          <span style={{ color: "#ff2d55", fontSize: 7, padding: "1px 4px", borderRadius: 3, background: "#ff2d5512", whiteSpace: "nowrap" }}>{a.type}</span>
          <span style={{ color: "#8e8e93", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{a.fromIP} → {a.toIP}</span>
        </div>
      ))}
      {attacks.length === 0 && <div style={{ color: "#2a3345", textAlign: "center", padding: 20 }}>Esperando actividad...</div>}
    </div>
  );
}
