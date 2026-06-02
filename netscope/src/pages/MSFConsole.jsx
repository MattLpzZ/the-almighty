export default function MSFConsole({ onBack }) {
  return (
    <div style={{ flex: 1, background: "#060810", display: "flex", flexDirection: "column",
                  alignItems: "center", justifyContent: "center", gap: 12,
                  fontFamily: "'IBM Plex Mono',monospace" }}>
      <div style={{ fontSize: 32, color: "#ff2d55" }}>💥</div>
      <div style={{ fontSize: 10, color: "#ff2d55", fontFamily: "'Orbitron',monospace",
                    fontWeight: 900, letterSpacing: 3 }}>MSF CONSOLE</div>
      <div style={{ fontSize: 8, color: "#2a3345", letterSpacing: 2 }}>IMPLEMENTACIÓN EN PROGRESO</div>
    </div>
  );
}
