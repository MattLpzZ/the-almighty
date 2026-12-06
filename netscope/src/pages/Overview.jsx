import { useWorkspace } from "../context/WorkspaceContext.jsx";

const TOOLS = [
  { id:"scanner",  icon:"⬡", label:"IP Scanner",      desc:"Ports, CVEs, geolocation from public sources. No key required.", tags:["Shodan","OTX","NVD","Globe Map"], live:true,  color:"#22c55e" },
  { id:"username", icon:"⊙", label:"Username Hunter",  desc:"Scan 200+ platforms for a username. Instant active profiles report.", tags:["Instagram","GitHub","Reddit","+200"],  live:false, color:"#3b82f6" },
  { id:"email",    icon:"◉", label:"Email OSINT",      desc:"Breach lookup, associated accounts and deliverability from one email.", tags:["HIBP","Hunter.io","Deliverability"], live:false, color:"#f59e0b" },
  { id:"recon",    icon:"◎", label:"Web Recon",        desc:"Subdomain enum, tech detection, exposed files and DNS records.",  tags:["crt.sh","DNS","File Hunt"],           live:true,  color:"#ef4444" },
  { id:"cve",      icon:"⟐", label:"CVE Hunter",       desc:"Search CVEs by software or version. Match against exposed targets.",  tags:["NVD","CVSS","Target Match"],         live:true,  color:"#8b5cf6" },
  { id:"dorks",    icon:"◇", label:"Dork Generator",   desc:"Generate ready-to-use Google/Bing dorks for any target domain.",    tags:["Google","Bing","Copy-ready"],         live:true,  color:"#06b6d4" },
];

const STATS = [
  { label:"IPs Scanned",         key:"ips",    delta:"↑ 23 this session",  up:true  },
  { label:"Open Vulnerabilities", key:"vulns",  delta:"↑ 12 critical",      up:false },
  { label:"Findings Saved",      key:"finds",  delta:"↑ 8 this session",   up:true  },
  { label:"Breach Records",      key:"breach", delta:"· HIBP database",    up:null  },
];

export default function Overview({ onNavigate }) {
  const { findings, cves } = useWorkspace();

  const statValues = {
    ips:    Math.max(0, findings.filter(f => f.type === "ip" || f.targetId?.includes(".")).length),
    vulns:  cves.length,
    finds:  findings.length,
    breach: "600+",
  };

  return (
    <div style={{ flex:1, overflowY:"auto", paddingBottom:48 }}>

      {/* ── HERO HEADER ── */}
      <div style={{
        position:"relative", overflow:"hidden", minHeight:200,
        borderBottom:"1px solid #1a1a1a",
        padding:"28px 28px 0",
      }}>
        <img
          src="/hero.gif"
          alt=""
          aria-hidden="true"
          style={{
            position:"absolute", right:0, top:0,
            height:"100%", width:"58%",
            objectFit:"cover", objectPosition:"left center",
            opacity:.5, pointerEvents:"none",
          }}
        />
        {/* left → right + top → bottom veil */}
        <div style={{
          position:"absolute", inset:0,
          background:"linear-gradient(90deg,#000 32%,rgba(0,0,0,.92) 56%,rgba(0,0,0,.2) 100%),linear-gradient(to bottom,transparent 35%,rgba(0,0,0,.7) 72%,#000 100%)",
          pointerEvents:"none",
        }} />

        <div style={{ position:"relative", zIndex:2 }}>
          <p style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#444", letterSpacing:3, marginBottom:6 }}>
            DASHBOARD / OVERVIEW
          </p>
          <h1 style={{ fontSize:28, fontWeight:700, color:"#fff", letterSpacing:"-.5px", marginBottom:16 }}>
            The Almighty
          </h1>
        </div>

        {/* tabs */}
        <div style={{ position:"relative", zIndex:2, display:"flex", gap:0 }}>
          {["Overview","Findings","Sessions"].map((t,i) => (
            <div key={t} style={{
              padding:"8px 16px", fontSize:12, fontWeight:500,
              color: i===0 ? "#fff" : "#444",
              borderBottom: i===0 ? "2px solid #fff" : "2px solid transparent",
              cursor:"pointer",
            }}>{t}</div>
          ))}
        </div>
      </div>

      {/* ── CONTENT ── */}
      <div style={{ padding:"20px 28px", display:"flex", flexDirection:"column", gap:20 }}>

        {/* STAT ROW */}
        <div style={{ display:"grid", gridTemplateColumns:"repeat(4,1fr)", gap:12 }}>
          {STATS.map(s => (
            <div key={s.label} style={{
              background:"#0a0a0a", border:"1px solid #282828",
              borderRadius:8, padding:16,
              display:"flex", flexDirection:"column", gap:8,
            }}>
              <div style={{ fontSize:11, color:"#444", fontWeight:500 }}>{s.label}</div>
              <div style={{ fontSize:22, fontWeight:700, color:"#fff", fontVariantNumeric:"tabular-nums" }}>
                {statValues[s.key]}
              </div>
              <div style={{
                fontFamily:"var(--font-mono)", fontSize:9,
                color: s.up === true ? "#22c55e" : s.up === false ? "#ef4444" : "#444",
              }}>{s.delta}</div>
            </div>
          ))}
        </div>

        {/* TOOLS SECTION LABEL */}
        <div style={{
          fontSize:11, fontWeight:600, color:"#888", letterSpacing:.5,
          textTransform:"uppercase",
          display:"flex", alignItems:"center", gap:8,
        }}>
          Intelligence Tools
          <div style={{ flex:1, height:1, background:"#1a1a1a" }} />
        </div>

        {/* TOOLS GRID */}
        <div style={{
          display:"grid", gridTemplateColumns:"repeat(3,1fr)",
          gap:1, background:"#1a1a1a",
          border:"1px solid #1a1a1a", borderRadius:8, overflow:"hidden",
        }}>
          {TOOLS.map(t => (
            <div
              key={t.id}
              onClick={() => !t.coming && onNavigate(t.id)}
              style={{
                background:"#0a0a0a", padding:"18px 20px",
                display:"flex", flexDirection:"column", gap:10,
                cursor: t.live ? "pointer" : "default",
                position:"relative", transition:"background .12s",
              }}
              onMouseEnter={e => { if(t.live) e.currentTarget.style.background="#111"; }}
              onMouseLeave={e => { e.currentTarget.style.background="#0a0a0a"; }}
            >
              {/* arrow hover */}
              {t.live && (
                <div className="tool-arrow" style={{
                  position:"absolute", top:16, right:16,
                  color:"#444", fontSize:11, opacity:0, transition:"opacity .12s",
                }}>↗</div>
              )}

              <div style={{ display:"flex", alignItems:"center", gap:10 }}>
                <div style={{
                  width:32, height:32, borderRadius:6,
                  background:`${t.color}10`, border:`1px solid ${t.color}20`,
                  display:"flex", alignItems:"center", justifyContent:"center",
                  fontSize:15, flexShrink:0,
                }}>{t.icon}</div>
                <div style={{ fontSize:12, fontWeight:600, color:"#fff" }}>{t.label}</div>
              </div>

              <div style={{ fontSize:11, color:"#444", lineHeight:1.6 }}>{t.desc}</div>

              <div style={{ display:"flex", flexWrap:"wrap", gap:4 }}>
                {t.tags.map(tag => (
                  <span key={tag} style={{
                    fontFamily:"var(--font-mono)", fontSize:8.5,
                    padding:"1px 6px", borderRadius:3,
                    background:"#111", border:"1px solid #222", color:"#444",
                  }}>{tag}</span>
                ))}
              </div>

              <div style={{ display:"flex", alignItems:"center", gap:4,
                            fontFamily:"var(--font-mono)", fontSize:8, letterSpacing:1,
                            color: t.live ? "#444" : "#444" }}>
                <span style={{
                  width:4, height:4, borderRadius:"50%",
                  background: t.live ? "#22c55e" : "#f59e0b",
                }} />
                {t.live ? "LIVE" : "COMING"}
              </div>
            </div>
          ))}
        </div>

        {/* FINDINGS TABLE */}
        <div style={{
          fontSize:11, fontWeight:600, color:"#888", letterSpacing:.5,
          textTransform:"uppercase",
          display:"flex", alignItems:"center", gap:8,
        }}>
          Recent Findings
          <div style={{ flex:1, height:1, background:"#1a1a1a" }} />
        </div>

        <div style={{ background:"#0a0a0a", border:"1px solid #1a1a1a", borderRadius:8, overflow:"hidden" }}>
          <div style={{ display:"flex", alignItems:"center", gap:10, padding:"12px 16px", borderBottom:"1px solid #1a1a1a" }}>
            <span style={{ fontSize:12, fontWeight:600, color:"#fff" }}>Session Findings</span>
            <span style={{
              fontFamily:"var(--font-mono)", fontSize:9,
              background:"#111", border:"1px solid #222",
              padding:"1px 6px", borderRadius:3, color:"#444",
            }}>{findings.length} entries</span>
          </div>

          {findings.length === 0 ? (
            <div style={{ padding:"32px 16px", textAlign:"center", color:"#333", fontFamily:"var(--font-mono)", fontSize:11 }}>
              No findings yet — run a scan to populate this table.
            </div>
          ) : (
            <table style={{ width:"100%", borderCollapse:"collapse" }}>
              <thead>
                <tr>
                  {["Target","Finding","Severity","Source","Time"].map(h => (
                    <th key={h} style={{
                      fontFamily:"var(--font-mono)", fontSize:9, letterSpacing:1,
                      textTransform:"uppercase", color:"#444", textAlign:"left",
                      padding:"8px 16px", borderBottom:"1px solid #1a1a1a", fontWeight:500,
                    }}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {findings.slice(0,10).map((f,i) => (
                  <tr key={i}>
                    <td style={{ padding:"10px 16px", fontFamily:"var(--font-mono)", fontSize:10, color:"#888", borderBottom:"1px solid #111" }}>{f.targetId || f.value || "—"}</td>
                    <td style={{ padding:"10px 16px", fontSize:11, color:"#888", borderBottom:"1px solid #111" }}>{f.type || f.label || "Finding"}</td>
                    <td style={{ padding:"10px 16px", borderBottom:"1px solid #111" }}>
                      <span style={{
                        fontFamily:"var(--font-mono)", fontSize:8.5, fontWeight:700,
                        padding:"2px 6px", borderRadius:3, letterSpacing:.5,
                        background:"rgba(59,130,246,.1)", color:"#3b82f6",
                        border:"1px solid rgba(59,130,246,.2)",
                      }}>INFO</span>
                    </td>
                    <td style={{ padding:"10px 16px", fontSize:11, color:"#444", borderBottom:"1px solid #111" }}>The Almighty</td>
                    <td style={{ padding:"10px 16px", fontFamily:"var(--font-mono)", fontSize:10, color:"#333", borderBottom:"1px solid #111" }}>just now</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>

      </div>
    </div>
  );
}
