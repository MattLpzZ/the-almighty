import { useState } from "react";

export default function ExportModal({ devices, onClose }) {
  const [format, setFormat] = useState("json");
  const generate = () => {
    const data = devices.map(d => ({
      ip: d.ip, country: d.country, score: d.score, device: d.dev.type, os: d.dev.os, org: d.org,
      ports: d.open.map(p => ({ port: p.port, service: p.n, risk: p.r })),
      vulnerabilities: d.vulns.map(v => ({ id: v.id, severity: v.sev, cvss: v.s, name: v.name })),
      ssl: d.ssl, honeypot: d.honeypot, lastSeen: d.lastSeen,
    }));
    let content, mime, ext;
    if (format === "json") {
      content = JSON.stringify(data, null, 2); mime = "application/json"; ext = "json";
    } else if (format === "csv") {
      const hdr = "IP,Country,Score,Device,OS,Org,Ports,Vulns,Honeypot\n";
      const rows = data.map(d => `${d.ip},${d.country},${d.score},"${d.device}","${d.os}","${d.org}","${d.ports.map(p => p.port).join(";")}",${d.vulnerabilities.length},${d.honeypot}`).join("\n");
      content = hdr + rows; mime = "text/csv"; ext = "csv";
    } else {
      const lines = data.map(d =>
        `══ ${d.ip} ══\nScore: ${d.score}/100 | ${d.device} | ${d.os}\nOrg: ${d.org} | Country: ${d.country}\nPorts: ${d.ports.map(p => `${p.port}/${p.service}(${p.risk})`).join(", ")}\nVulns: ${d.vulnerabilities.map(v => `${v.id}[${v.severity}]`).join(", ") || "None"}\n${d.honeypot ? "⚠ POSSIBLE HONEYPOT\n" : ""}${"─".repeat(50)}`
      ).join("\n\n");
      content = `NETSCOPE INTELLIGENCE REPORT\nGenerated: ${new Date().toISOString()}\nTotal Hosts: ${data.length}\n${"═".repeat(50)}\n\n${lines}`;
      mime = "text/plain"; ext = "txt";
    }
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a"); a.href = url; a.download = `netscope-report.${ext}`; a.click();
    URL.revokeObjectURL(url);
  };
  return (
    <div style={{ position: "fixed", inset: 0, background: "#000000aa", zIndex: 999, display: "flex", alignItems: "center", justifyContent: "center" }} onClick={onClose}>
      <div style={{ background: "#0c1020", border: "1px solid #1a2540", borderRadius: 14, padding: 24, width: 360 }} onClick={e => e.stopPropagation()}>
        <h3 style={{ fontFamily: "'Orbitron'", fontSize: 14, color: "#32d74b", marginBottom: 14, letterSpacing: 2 }}>EXPORTAR REPORTE</h3>
        <p style={{ fontSize: 10, color: "#8e8e93", marginBottom: 14 }}>{devices.length} hosts serán incluidos.</p>
        <div style={{ display: "flex", gap: 6, marginBottom: 16 }}>
          {["json", "csv", "txt"].map(f => (
            <button key={f} onClick={() => setFormat(f)}
              style={{ flex: 1, padding: "8px 0", background: format === f ? "#32d74b15" : "#080a14", border: `1px solid ${format === f ? "#32d74b" : "#1a2540"}`, borderRadius: 6, color: format === f ? "#32d74b" : "#4a5568", fontWeight: 700, fontSize: 11, fontFamily: "inherit", cursor: "pointer", textTransform: "uppercase", letterSpacing: 1 }}>
              {f}
            </button>
          ))}
        </div>
        <div style={{ display: "flex", gap: 8 }}>
          <button onClick={generate}
            style={{ flex: 1, padding: "10px 0", background: "#32d74b", border: "none", borderRadius: 8, color: "#04060c", fontWeight: 800, fontSize: 11, fontFamily: "inherit", cursor: "pointer", letterSpacing: 1 }}>
            ↓ DESCARGAR
          </button>
          <button onClick={onClose}
            style={{ padding: "10px 16px", background: "transparent", border: "1px solid #1a2540", borderRadius: 8, color: "#4a5568", fontSize: 11, fontFamily: "inherit", cursor: "pointer" }}>
            Cerrar
          </button>
        </div>
      </div>
    </div>
  );
}
