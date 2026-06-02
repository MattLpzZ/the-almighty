export default function SQLiTester({ onBack }) {
  return (
    <div style={{ flex: 1, background: "#060810", display: "flex", flexDirection: "column",
                  alignItems: "center", justifyContent: "center", gap: 12,
                  fontFamily: "'IBM Plex Mono',monospace" }}>
      <div style={{ fontSize: 32, color: "#bf5af2" }}>💉</div>
      <div style={{ fontSize: 10, color: "#bf5af2", fontFamily: "'Orbitron',monospace",
                    fontWeight: 900, letterSpacing: 3 }}>SQLi TESTER</div>
      <div style={{ fontSize: 8, color: "#2a3345", letterSpacing: 2 }}>IMPLEMENTACIÓN EN PROGRESO</div>
    </div>
  );
}
