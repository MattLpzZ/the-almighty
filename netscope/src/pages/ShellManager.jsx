export default function ShellManager({ onBack }) {
  return (
    <div style={{ flex: 1, background: "#060810", display: "flex", flexDirection: "column",
                  alignItems: "center", justifyContent: "center", gap: 12,
                  fontFamily: "'IBM Plex Mono',monospace" }}>
      <div style={{ fontSize: 32, color: "#32d74b" }}>🐚</div>
      <div style={{ fontSize: 10, color: "#32d74b", fontFamily: "'Orbitron',monospace",
                    fontWeight: 900, letterSpacing: 3 }}>SHELL MANAGER</div>
      <div style={{ fontSize: 8, color: "#2a3345", letterSpacing: 2 }}>IMPLEMENTACIÓN EN PROGRESO</div>
    </div>
  );
}
