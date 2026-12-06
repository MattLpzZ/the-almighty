import { useState, useRef, useCallback, useEffect } from "react";
import GlobeMap from "./components/GlobeMap.jsx";
import { useWorkspace } from "./context/WorkspaceContext.jsx";
import { shodanLookup, ipinfoLookup, otxIPLookup } from "./utils/osint.js";
import { PORTS } from "./data/datasets.js";

// ── Seed pool: IPs known to appear in Shodan with CVEs ──────────────────────
const SEED_POOL = [
  "45.33.32.156","198.20.69.74","71.6.165.200","71.6.158.166","209.141.33.195",
  "5.196.1.129","185.220.101.1","51.75.33.127","192.42.116.16","162.247.74.74",
  "104.248.99.32","146.185.167.43","89.248.167.131","94.102.49.190","185.142.236.34",
  "80.82.77.33","80.82.77.139","93.174.95.106","85.25.43.94","95.211.108.117",
  "193.142.147.65","37.49.230.223","77.247.108.163","199.195.254.81","107.170.78.5",
  "167.248.133.60","163.172.149.155","212.47.235.82","198.143.168.63","193.169.252.173",
  "5.188.86.172","91.108.4.1","109.237.98.26","143.244.37.159","64.113.32.29",
  "198.98.51.189","192.99.14.13","46.161.40.37","43.242.204.60","185.180.143.49",
  "185.19.85.130","45.142.212.100","195.178.110.198","77.73.134.34","5.252.22.98",
  "179.43.128.0","37.187.129.166","51.254.25.115","188.166.171.75","178.62.197.82",
];

const SEV_COLOR = { CRITICAL:"#ef4444", HIGH:"#f97316", MEDIUM:"#f59e0b", LOW:"#3b82f6" };
const SEV_BG    = { CRITICAL:"rgba(239,68,68,.12)", HIGH:"rgba(249,115,22,.12)", MEDIUM:"rgba(245,158,11,.12)", LOW:"rgba(59,130,246,.12)" };

function mapPort(port, cpes = []) {
  const info = PORTS[String(port)] || { n:"unknown", r:"medium", cat:"other" };
  return { port, n: info.n, r: info.r };
}

function mapVulns(ids = []) {
  return ids.slice(0, 12).map(id => {
    const num = parseInt((id.split("-")[2] || "0").replace(/\D/g, ""), 10);
    const s   = num > 55000 ? 9.1 : num > 35000 ? 7.4 : 5.5;
    const sev = s >= 9 ? "CRITICAL" : s >= 7 ? "HIGH" : s >= 4 ? "MEDIUM" : "LOW";
    return { id, s, sev };
  });
}

function inferIcon(cpes = [], ports = []) {
  const c = cpes.join(" ").toLowerCase();
  if (/nginx|apache|iis/.test(c))  return "🌐";
  if (/windows/.test(c))           return "🪟";
  if (/linux/.test(c))             return "🐧";
  if (/cisco|juniper/.test(c))     return "🔌";
  if (ports.includes(3389))        return "🖥";
  if (ports.includes(25))          return "📧";
  return "💻";
}

function shuffle(arr) {
  const a = [...arr];
  for (let i = a.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}

export default function IPScanner() {
  const { addTarget, addPort, addCve, addFinding } = useWorkspace();

  const [running,  setRunning]  = useState(false);
  const [devices,  setDevices]  = useState([]);
  const [selected, setSelected] = useState(null);
  const [feed,     setFeed]     = useState([]);      // live signal rows
  const [attacks,  setAttacks]  = useState([]);
  const [stats,    setStats]    = useState({ hosts:0, vulns:0, critical:0 });

  const containerRef = useRef(null);
  const [dims, setDims] = useState({ w: 900, h: 560 });
  const queueRef  = useRef([]);
  const timerRef  = useRef(null);
  const abortRef  = useRef(null);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const ro = new ResizeObserver(([e]) => setDims({ w: e.contentRect.width, h: e.contentRect.height }));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  function pushSignal(sig) {
    setFeed(prev => [sig, ...prev].slice(0, 80));
  }

  async function fetchIP(ip, signal) {
    try {
      const [shodan, ipinfo, otx] = await Promise.all([
        shodanLookup(ip, signal).catch(() => null),
        ipinfoLookup(ip, signal).catch(() => null),
        otxIPLookup(ip, signal).catch(() => null),
      ]);

      // Skip IPs with no interesting data
      if (!shodan?.vulns?.length && !shodan?.ports?.length) return;

      const loc = ipinfo?.loc?.split(",").map(Number) || [otx?.lat ?? 0, otx?.lng ?? 0];
      const lat  = loc[0] || 0;
      const lng  = loc[1] || 0;
      if (!lat && !lng) return;

      const org     = ipinfo?.org?.replace(/^AS\d+\s+/, "") || "Unknown";
      const cc      = ipinfo?.country || otx?.countryCode || "??";
      const city    = ipinfo?.city || otx?.city || null;
      const vulns   = mapVulns(shodan?.vulns || []);
      const open    = (shodan?.ports || []).map(p => mapPort(p, shodan?.cpes));
      const icon    = inferIcon(shodan?.cpes || [], shodan?.ports || []);

      // Score
      let score = 100;
      score -= vulns.filter(v => v.sev === "CRITICAL").length * 15;
      score -= vulns.filter(v => v.sev === "HIGH").length * 8;
      score -= vulns.filter(v => v.sev === "MEDIUM").length * 3;
      score -= open.filter(p => p.r === "critical").length * 8;
      score = Math.max(0, Math.min(100, Math.round(score)));

      const device = { ip, lat, lng, cc, city, org, icon, open, vulns, score, isReal:true, honeypot: (shodan?.tags || []).includes("honeypot"), dev:{icon}, ts: Date.now() };

      setDevices(prev => {
        const idx = prev.findIndex(d => d.ip === ip);
        return idx >= 0 ? prev.map((d,i) => i===idx ? device : d) : [...prev.slice(-49), device];
      });

      // Attack arcs: pick a random existing device as "source" for the arc
      setDevices(prev => {
        if (prev.length > 1) {
          const src = prev[Math.floor(Math.random() * (prev.length - 1))];
          setAttacks(a => [...a.slice(-15), { fromLat: src.lat, fromLng: src.lng, toLat: lat, toLng: lng, sev: vulns[0]?.sev || "LOW" }]);
        }
        return prev;
      });

      // Update global stats
      setStats(s => ({
        hosts: s.hosts + 1,
        vulns: s.vulns + vulns.length,
        critical: s.critical + vulns.filter(v => v.sev === "CRITICAL").length,
      }));

      // Push each CVE as a signal row
      vulns.slice(0, 3).forEach(v => {
        pushSignal({
          id: v.id, ip, cc, city, org,
          sev: v.sev, score: v.s,
          port: open[0]?.port || null,
          ts: new Date().toLocaleTimeString("es", { hour:"2-digit", minute:"2-digit", second:"2-digit" }),
        });
        addCve({ cveId: v.id, targetId: ip, cvss: v.s, severity: v.sev });
      });

      open.slice(0, 5).forEach(p => addPort({ targetId: ip, port: p.port, service: p.n, risk: p.r }));
      addTarget({ value: ip, type: "ip", addedFrom: "scanner" });

      if (vulns.some(v => v.sev === "CRITICAL" || v.sev === "HIGH")) {
        addFinding({ targetId: ip, type: "IP Scan", label: `${vulns.length} CVEs · ${cc}`, severity: vulns[0].sev, detail: vulns.map(v => v.id).slice(0,3).join(", "), source: "IP Scanner" });
      }

    } catch (err) {
      if (err.name === "AbortError") throw err;
    }
  }

  async function runQueue(signal) {
    while (true) {
      if (signal.aborted) return;
      if (queueRef.current.length === 0) {
        // Reshuffle pool when exhausted
        queueRef.current = shuffle(SEED_POOL);
      }
      const ip = queueRef.current.shift();
      await fetchIP(ip, signal).catch(e => { if (e.name === "AbortError") return; });
      if (signal.aborted) return;
      // 1.5–3s between requests (respectful rate)
      await new Promise(r => setTimeout(r, 1500 + Math.random() * 1500));
    }
  }

  const start = useCallback(() => {
    if (running) return;
    abortRef.current = new AbortController();
    queueRef.current = shuffle(SEED_POOL);
    setRunning(true);
    runQueue(abortRef.current.signal).catch(() => {});
  }, [running]);

  const stop = useCallback(() => {
    abortRef.current?.abort();
    abortRef.current = null;
    setRunning(false);
  }, []);

  useEffect(() => () => abortRef.current?.abort(), []);

  const selectedDevice = devices.find(d => d.ip === selected);

  const CSS = `
    @keyframes blink{0%,100%{opacity:1}50%{opacity:.25}}
    @keyframes fadeIn{from{opacity:0;transform:translateY(-4px)}to{opacity:1;transform:none}}
    .feed-row{animation:fadeIn .25s ease;}
    ::-webkit-scrollbar{width:3px}
    ::-webkit-scrollbar-track{background:#000}
    ::-webkit-scrollbar-thumb{background:#1a1a1a;border-radius:2px}
  `;

  return (
    <div style={{ display:"flex", flexDirection:"column", flex:1, overflow:"hidden", background:"#000" }}>
      <style>{CSS}</style>

      {/* ── TOP STATUS BAR ── */}
      <div style={{
        display:"flex", alignItems:"center", gap:16,
        padding:"10px 20px", borderBottom:"1px solid #1a1a1a",
        background:"#000", flexShrink:0,
      }}>
        {/* Live / stop button */}
        {!running ? (
          <button onClick={start} style={{
            display:"flex", alignItems:"center", gap:8,
            height:32, padding:"0 18px", borderRadius:6,
            background:"#fff", border:"1px solid #fff",
            color:"#000", fontFamily:"var(--font-mono)", fontSize:10,
            fontWeight:700, letterSpacing:1.5, cursor:"pointer",
          }}>
            ▶ START FEED
          </button>
        ) : (
          <button onClick={stop} style={{
            display:"flex", alignItems:"center", gap:8,
            height:32, padding:"0 18px", borderRadius:6,
            background:"transparent", border:"1px solid #ef4444",
            color:"#ef4444", fontFamily:"var(--font-mono)", fontSize:10,
            fontWeight:700, letterSpacing:1.5, cursor:"pointer",
          }}>
            ■ STOP
          </button>
        )}

        {/* Live indicator */}
        {running && (
          <div style={{ display:"flex", alignItems:"center", gap:6 }}>
            <span style={{ width:6, height:6, borderRadius:"50%", background:"#22c55e", animation:"blink 1.2s ease-in-out infinite", display:"block" }} />
            <span style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#22c55e", letterSpacing:1.5 }}>LIVE</span>
          </div>
        )}

        <div style={{ width:1, height:16, background:"#1a1a1a" }} />

        {/* Stats */}
        {[
          { label:"HOSTS", val: stats.hosts },
          { label:"CVEs DETECTED", val: stats.vulns },
          { label:"CRITICAL", val: stats.critical },
        ].map(s => (
          <div key={s.label} style={{ display:"flex", alignItems:"baseline", gap:6 }}>
            <span style={{
              fontFamily:"var(--font-mono)", fontSize:16, fontWeight:700,
              color: s.label === "CRITICAL" && s.val > 0 ? "#ef4444" : "#fff",
            }}>{s.val}</span>
            <span style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#444", letterSpacing:1 }}>{s.label}</span>
          </div>
        ))}

        <div style={{ marginLeft:"auto", fontFamily:"var(--font-mono)", fontSize:9, color:"#333" }}>
          Sources: Shodan InternetDB · ipinfo.io · AlienVault OTX
        </div>
      </div>

      {/* ── BODY ── */}
      <div style={{ display:"flex", flex:1, overflow:"hidden" }}>

        {/* Globe */}
        <div ref={containerRef} style={{ flex:1, overflow:"hidden", position:"relative" }}>
          <GlobeMap
            devices={devices}
            selected={selected}
            onSelect={ip => setSelected(ip)}
            attacks={attacks}
            width={dims.w}
            height={dims.h}
          />

          {/* Empty state */}
          {!running && devices.length === 0 && (
            <div style={{
              position:"absolute", inset:0, display:"flex",
              alignItems:"center", justifyContent:"center", pointerEvents:"none",
            }}>
              <div style={{ textAlign:"center", display:"flex", flexDirection:"column", alignItems:"center", gap:10 }}>
                <div style={{ fontFamily:"var(--font-mono)", fontSize:11, color:"#333", letterSpacing:2 }}>FEED OFFLINE</div>
                <div style={{ fontSize:11, color:"#1f1f1f" }}>Press START FEED to begin receiving threat signals</div>
              </div>
            </div>
          )}
        </div>

        {/* ── RIGHT PANEL ── */}
        <div style={{
          width:320, flexShrink:0, borderLeft:"1px solid #1a1a1a",
          display:"flex", flexDirection:"column", background:"#000", overflow:"hidden",
        }}>

          {/* Panel tabs */}
          <div style={{ display:"flex", borderBottom:"1px solid #1a1a1a", flexShrink:0 }}>
            {["SIGNALS", "HOST DETAIL"].map((t, i) => (
              <div key={t} style={{
                flex:1, padding:"10px 0", textAlign:"center",
                fontFamily:"var(--font-mono)", fontSize:9, letterSpacing:1,
                color: (i === 0 && !selectedDevice) || (i === 1 && selectedDevice) ? "#fff" : "#444",
                borderBottom: (i === 0 && !selectedDevice) || (i === 1 && selectedDevice) ? "1px solid #fff" : "1px solid transparent",
                cursor:"pointer", transition:"color .1s",
                marginBottom:-1,
              }} onClick={() => i === 0 && setSelected(null)}>
                {t}
                {i === 0 && feed.length > 0 && (
                  <span style={{
                    marginLeft:6, background:"#22c55e", color:"#000",
                    borderRadius:3, padding:"1px 4px",
                    fontFamily:"var(--font-mono)", fontSize:7.5, fontWeight:700,
                  }}>{feed.length}</span>
                )}
              </div>
            ))}
          </div>

          {/* SIGNALS tab */}
          {!selectedDevice && (
            <div style={{ flex:1, overflowY:"auto", display:"flex", flexDirection:"column" }}>
              {feed.length === 0 ? (
                <div style={{
                  flex:1, display:"flex", alignItems:"center", justifyContent:"center",
                  flexDirection:"column", gap:8,
                }}>
                  <div style={{ width:36, height:36, borderRadius:8, background:"#0a0a0a", border:"1px solid #1a1a1a", display:"flex", alignItems:"center", justifyContent:"center", fontSize:16 }}>⬡</div>
                  <div style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#333", letterSpacing:1, textAlign:"center" }}>
                    {running ? "SCANNING NETWORK…" : "NO SIGNALS YET"}
                  </div>
                </div>
              ) : (
                feed.map((sig, i) => (
                  <div
                    key={i}
                    className="feed-row"
                    style={{
                      padding:"10px 14px", borderBottom:"1px solid #0d0d0d",
                      cursor:"pointer", transition:"background .1s",
                      borderLeft:`2px solid ${SEV_COLOR[sig.sev] || "#444"}`,
                    }}
                    onClick={() => setSelected(sig.ip)}
                    onMouseEnter={e => e.currentTarget.style.background="#0a0a0a"}
                    onMouseLeave={e => e.currentTarget.style.background="transparent"}
                  >
                    <div style={{ display:"flex", alignItems:"flex-start", justifyContent:"space-between", gap:6, marginBottom:4 }}>
                      <span style={{ fontFamily:"var(--font-mono)", fontSize:10, fontWeight:700, color:"#fff" }}>{sig.id}</span>
                      <span style={{
                        fontFamily:"var(--font-mono)", fontSize:7.5, fontWeight:700,
                        padding:"1px 5px", borderRadius:3, letterSpacing:.5, flexShrink:0,
                        background: SEV_BG[sig.sev] || "#111",
                        color: SEV_COLOR[sig.sev] || "#888",
                        border:`1px solid ${SEV_COLOR[sig.sev] ? SEV_COLOR[sig.sev]+"30" : "#222"}`,
                      }}>{sig.sev}</span>
                    </div>
                    <div style={{ display:"flex", gap:6, alignItems:"center" }}>
                      <span style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#444" }}>{sig.ip}</span>
                      {sig.cc && <span style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#333" }}>· {sig.cc}</span>}
                      {sig.port && <span style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#333" }}>· :{sig.port}</span>}
                    </div>
                    {sig.org && sig.org !== "Unknown" && (
                      <div style={{ fontSize:9, color:"#333", marginTop:2, overflow:"hidden", whiteSpace:"nowrap", textOverflow:"ellipsis" }}>{sig.org.slice(0, 36)}</div>
                    )}
                    <div style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#222", marginTop:3 }}>{sig.ts}</div>
                  </div>
                ))
              )}
            </div>
          )}

          {/* HOST DETAIL tab */}
          {selectedDevice && (
            <div style={{ flex:1, overflowY:"auto" }}>

              {/* Host header */}
              <div style={{ padding:"14px 16px", borderBottom:"1px solid #111" }}>
                <div style={{ display:"flex", alignItems:"center", gap:10, marginBottom:8 }}>
                  <div style={{
                    width:34, height:34, borderRadius:6, background:"#0a0a0a",
                    border:"1px solid #1a1a1a", display:"flex", alignItems:"center",
                    justifyContent:"center", fontSize:15, flexShrink:0,
                  }}>{selectedDevice.icon || "💻"}</div>
                  <div style={{ flex:1, minWidth:0 }}>
                    <div style={{ fontFamily:"var(--font-mono)", fontSize:11, fontWeight:700, color:"#fff" }}>{selectedDevice.ip}</div>
                    <div style={{ fontSize:10, color:"#444", overflow:"hidden", textOverflow:"ellipsis", whiteSpace:"nowrap" }}>
                      {[selectedDevice.cc, selectedDevice.city, selectedDevice.org?.slice(0,20)].filter(Boolean).join(" · ")}
                    </div>
                  </div>
                  <div style={{ textAlign:"center", flexShrink:0 }}>
                    <div style={{
                      fontSize:18, fontWeight:700, fontFamily:"var(--font-mono)",
                      color: selectedDevice.score >= 70 ? "#22c55e" : selectedDevice.score >= 40 ? "#f59e0b" : "#ef4444",
                    }}>{selectedDevice.score}</div>
                    <div style={{ fontFamily:"var(--font-mono)", fontSize:7, color:"#444", letterSpacing:1 }}>SCORE</div>
                  </div>
                </div>

                <button
                  onClick={() => setSelected(null)}
                  style={{
                    width:"100%", height:26, borderRadius:4,
                    background:"transparent", border:"1px solid #1a1a1a",
                    color:"#444", fontFamily:"var(--font-mono)", fontSize:9,
                    letterSpacing:1, cursor:"pointer",
                  }}>← BACK TO SIGNALS</button>
              </div>

              {/* Ports */}
              {selectedDevice.open?.length > 0 && (
                <div style={{ padding:"10px 16px", borderBottom:"1px solid #111" }}>
                  <div style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#444", letterSpacing:1, marginBottom:7 }}>
                    OPEN PORTS · {selectedDevice.open.length}
                  </div>
                  <div style={{ display:"flex", flexWrap:"wrap", gap:5 }}>
                    {selectedDevice.open.map(p => (
                      <span key={p.port} style={{
                        fontFamily:"var(--font-mono)", fontSize:9.5, fontWeight:600,
                        padding:"3px 7px", borderRadius:4,
                        background: p.r === "critical" ? "rgba(239,68,68,.1)" : p.r === "high" ? "rgba(249,115,22,.1)" : "#0a0a0a",
                        border:`1px solid ${p.r === "critical" ? "rgba(239,68,68,.25)" : p.r === "high" ? "rgba(249,115,22,.25)" : "#1a1a1a"}`,
                        color: p.r === "critical" ? "#ef4444" : p.r === "high" ? "#f97316" : "#666",
                      }}>{p.port}</span>
                    ))}
                  </div>
                </div>
              )}

              {/* CVEs */}
              {selectedDevice.vulns?.length > 0 ? (
                <div style={{ padding:"10px 16px" }}>
                  <div style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#444", letterSpacing:1, marginBottom:7 }}>
                    VULNERABILITIES · {selectedDevice.vulns.length}
                  </div>
                  <div style={{ display:"flex", flexDirection:"column", gap:5 }}>
                    {selectedDevice.vulns.sort((a,b) => b.s - a.s).map(v => (
                      <div key={v.id} style={{
                        display:"flex", alignItems:"center", gap:8,
                        padding:"8px 10px", borderRadius:5,
                        background:"#0a0a0a", border:"1px solid #1a1a1a",
                        borderLeft:`2px solid ${SEV_COLOR[v.sev] || "#444"}`,
                      }}>
                        <span style={{ fontFamily:"var(--font-mono)", fontSize:10, fontWeight:700, color:"#fff", flex:1 }}>{v.id}</span>
                        <span style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#444" }}>{v.s.toFixed(1)}</span>
                        <span style={{
                          fontFamily:"var(--font-mono)", fontSize:7.5, fontWeight:700,
                          padding:"1px 5px", borderRadius:3,
                          background: SEV_BG[v.sev] || "#111",
                          color: SEV_COLOR[v.sev] || "#888",
                          border:`1px solid ${SEV_COLOR[v.sev] ? SEV_COLOR[v.sev]+"30" : "#222"}`,
                        }}>{v.sev}</span>
                      </div>
                    ))}
                  </div>
                </div>
              ) : (
                <div style={{ padding:16, fontFamily:"var(--font-mono)", fontSize:9, color:"#333", textAlign:"center" }}>NO CVEs FOUND</div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
