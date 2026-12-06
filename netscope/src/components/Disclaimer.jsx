import { useState, useEffect } from "react";

const KEY = "netscope_disclaimer_v1";

export default function Disclaimer({ onAccept }) {
  const [checked, setChecked] = useState(false);
  const [visible, setVisible]  = useState(false);

  useEffect(() => {
    if (!localStorage.getItem(KEY)) setVisible(true);
    else onAccept();
  }, []);

  function accept() {
    if (!checked) return;
    localStorage.setItem(KEY, "1");
    setVisible(false);
    onAccept();
  }

  if (!visible) return null;

  return (
    <div style={{
      position: "fixed", inset: 0, zIndex: 9999,
      background: "rgba(2,4,10,.97)", backdropFilter: "blur(16px)",
      display: "flex", alignItems: "center", justifyContent: "center",
      fontFamily: "'IBM Plex Mono',monospace",
    }}>
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500;700&family=Orbitron:wght@700;900&display=swap');
        @keyframes glowPulse{0%,100%{box-shadow:0 0 20px #ff2d5520}50%{box-shadow:0 0 40px #ff2d5540}}
        .disc-accept:hover:not(:disabled){background:#32d74b18!important;border-color:#32d74b!important;color:#32d74b!important}
        .disc-accept:disabled{opacity:.4;cursor:not-allowed}
      `}</style>

      <div style={{
        maxWidth: 560, width: "90%",
        background: "#03050e",
        border: "1px solid #ff2d5530",
        borderRadius: 12,
        padding: "36px 36px 28px",
        animation: "glowPulse 3s ease infinite",
        display: "flex", flexDirection: "column", gap: 20,
      }}>

        {/* Header */}
        <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
          <div style={{
            width: 40, height: 40, borderRadius: 8,
            background: "#ff2d5510", border: "1px solid #ff2d5530",
            display: "flex", alignItems: "center", justifyContent: "center",
            fontSize: 20,
          }}>⚠</div>
          <div>
            <div style={{ fontFamily: "'Orbitron'", fontSize: 14, fontWeight: 900,
                          color: "#e5e5e7", letterSpacing: 3 }}>
              NET<span style={{ color: "#32d74b" }}>SCOPE</span>
            </div>
            <div style={{ fontSize: 7.5, color: "#ff2d55", letterSpacing: 2, marginTop: 2 }}>
              AUTHORIZED USE ONLY — LEGAL NOTICE
            </div>
          </div>
        </div>

        {/* Body */}
        <div style={{
          background: "#06090f", border: "1px solid #0d1322", borderRadius: 8,
          padding: "18px 20px", display: "flex", flexDirection: "column", gap: 12,
        }}>
          {[
            {
              icon: "⬡",
              color: "#32d74b",
              text: "NetScope is an open-source OSINT and vulnerability intelligence tool designed for security researchers, penetration testers, and IT professionals.",
            },
            {
              icon: "◎",
              color: "#ffd60a",
              text: "All scans and queries use publicly available data sources (Shodan InternetDB, ipinfo.io, AlienVault OTX, NVD, crt.sh). No active exploitation is performed.",
            },
            {
              icon: "◉",
              color: "#ff9f0a",
              text: "You must have explicit written authorization from the system owner before scanning any target. Unauthorized scanning may violate local and international law (CFAA, GDPR, etc.).",
            },
            {
              icon: "⊙",
              color: "#ff2d55",
              text: "The developers assume no liability for misuse of this tool. By proceeding, you accept full legal responsibility for your actions.",
            },
          ].map((item, i) => (
            <div key={i} style={{ display: "flex", gap: 10, alignItems: "flex-start" }}>
              <span style={{ color: item.color, fontSize: 11, flexShrink: 0, marginTop: 1 }}>{item.icon}</span>
              <p style={{ fontSize: 9.5, color: "#8e9bb0", lineHeight: 1.75, margin: 0 }}>{item.text}</p>
            </div>
          ))}
        </div>

        {/* Checkbox */}
        <label style={{
          display: "flex", alignItems: "center", gap: 10, cursor: "pointer",
          padding: "10px 14px",
          background: checked ? "#32d74b08" : "#06090f",
          border: `1px solid ${checked ? "#32d74b30" : "#0d1322"}`,
          borderRadius: 7, transition: "all .15s",
        }}>
          <div onClick={() => setChecked(v => !v)} style={{
            width: 14, height: 14, borderRadius: 3, flexShrink: 0,
            background: checked ? "#32d74b" : "transparent",
            border: `1.5px solid ${checked ? "#32d74b" : "#2a3345"}`,
            display: "flex", alignItems: "center", justifyContent: "center",
            transition: "all .12s",
          }}>
            {checked && <span style={{ color: "#000", fontSize: 9, fontWeight: 900, lineHeight: 1 }}>✓</span>}
          </div>
          <span style={{ fontSize: 9, color: checked ? "#c5d0dc" : "#4a5568", lineHeight: 1.6 }}>
            I confirm that I am a security professional and will only scan systems I own or have explicit written authorization to test. I accept full responsibility for my use of this tool.
          </span>
        </label>

        {/* Button */}
        <button
          className="disc-accept"
          disabled={!checked}
          onClick={accept}
          style={{
            width: "100%", padding: "11px",
            background: "transparent",
            border: `1px solid ${checked ? "#32d74b60" : "#1a2235"}`,
            borderRadius: 7,
            color: checked ? "#32d74b" : "#2a3345",
            fontSize: 9, fontWeight: 700, letterSpacing: 2,
            cursor: checked ? "pointer" : "not-allowed",
            fontFamily: "inherit",
            transition: "all .15s",
          }}>
          ACKNOWLEDGE &amp; ENTER NETSCOPE →
        </button>

        <p style={{ fontSize: 7.5, color: "#1e2a3a", textAlign: "center", margin: 0 }}>
          For educational and authorized security research purposes only · MIT License · soymattlpzz
        </p>
      </div>
    </div>
  );
}
