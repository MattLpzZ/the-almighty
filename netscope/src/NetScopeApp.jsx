import { useState, useRef, useCallback, useEffect } from "react";
import GlobeMap from "./components/GlobeMap.jsx";
import { useWorkspace } from "./context/WorkspaceContext.jsx";
import { shodanLookup, ipinfoLookup, otxIPLookup } from "./utils/osint.js";
import { PORTS } from "./data/datasets.js";

// ── Seed pool: diverse IPs across Shodan ─────────────────────────────────────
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
  "185.220.100.240","185.220.100.241","185.220.100.242","185.220.100.243","185.220.100.244",
  "198.20.69.72","198.20.69.73","71.6.146.185","71.6.146.186","71.6.146.187",
  "218.92.0.1","218.92.0.2","59.63.188.1","60.191.0.1","1.180.0.1",
];

// ── Device type classification ─────────────────────────────────────────────────
const DEVICE_TYPES = {
  CAMERA:     { label:"CAMERA",     icon:"📷", color:"#f97316", bg:"rgba(249,115,22,.12)"  },
  INDUSTRIAL: { label:"INDUSTRIAL", icon:"🏭", color:"#ef4444", bg:"rgba(239,68,68,.12)"   },
  ROUTER:     { label:"ROUTER",     icon:"📡", color:"#8b5cf6", bg:"rgba(139,92,246,.12)"  },
  PRINTER:    { label:"PRINTER",    icon:"🖨",  color:"#06b6d4", bg:"rgba(6,182,212,.12)"   },
  NAS:        { label:"NAS",        icon:"🗄",  color:"#f59e0b", bg:"rgba(245,158,11,.12)"  },
  DATABASE:   { label:"DATABASE",   icon:"💾", color:"#3b82f6", bg:"rgba(59,130,246,.12)"  },
  RDP:        { label:"RDP",        icon:"🖥",  color:"#ec4899", bg:"rgba(236,72,153,.12)"  },
  WEBSERVER:  { label:"WEB",        icon:"🌐", color:"#22c55e", bg:"rgba(34,197,94,.12)"   },
  SSH:        { label:"SSH",        icon:"🔒", color:"#888",    bg:"rgba(136,136,136,.08)" },
  UNKNOWN:    { label:"UNKNOWN",    icon:"💻", color:"#444",    bg:"rgba(68,68,68,.08)"    },
};

function classifyDevice(cpes = [], ports = []) {
  const c = cpes.join(" ").toLowerCase();

  if (/hikvision|dahua|axis.*network|foscam|mobotix|vivotek|amcrest|reolink|pelco|hanwha|ipcam|netwave/.test(c) ||
      ports.some(p => [554, 8554, 37777, 34567, 8000].includes(p) && !ports.includes(80)))
    return "CAMERA";

  if (/schneider|siemens|rockwell|allen.brad|abb|honeywell|ge.automation|omron|beckhoff|codesys/.test(c) ||
      ports.some(p => [502, 102, 47808, 20000, 44818, 4840, 2404].includes(p)))
    return "INDUSTRIAL";

  if (ports.some(p => [9100, 631, 515].includes(p)) ||
      /hp.*laserjet|xerox|brother.*mfc|lexmark|canon.*printer|kyocera|ricoh|epson/.test(c))
    return "PRINTER";

  if (ports.some(p => [5000, 32400, 8081].includes(p)) ||
      /synology|qnap|western.digital|wd.*mycloud|netgear.*readynas|freenas|openmediavault/.test(c))
    return "NAS";

  if (/cisco|mikrotik|tp.link|dlink|d-link|netgear|asus.*router|ubiquiti|openwrt|edgerouter/.test(c) ||
      (ports.includes(23) && ports.length <= 4) || ports.includes(161))
    return "ROUTER";

  if (ports.some(p => [3306, 5432, 27017, 6379, 1521, 1433, 9200, 5984, 7474].includes(p)))
    return "DATABASE";

  if (ports.includes(3389))
    return "RDP";

  if (/nginx|apache|iis|caddy|lighttpd/.test(c))
    return "WEBSERVER";

  if (ports.includes(22) && ports.length <= 2)
    return "SSH";

  return "UNKNOWN";
}

const SEV_COLOR = { CRITICAL:"#ef4444", HIGH:"#f97316", MEDIUM:"#f59e0b", LOW:"#3b82f6" };
const SEV_BG    = { CRITICAL:"rgba(239,68,68,.12)", HIGH:"rgba(249,115,22,.12)", MEDIUM:"rgba(245,158,11,.12)", LOW:"rgba(59,130,246,.12)" };

function mapPort(port) {
  const info = PORTS[String(port)] || { n:"unknown", r:"medium" };
  return { port, n:info.n, r:info.r };
}

function mapVulns(ids = []) {
  return ids.slice(0, 12).map(id => {
    const num = parseInt((id.split("-")[2] || "0").replace(/\D/g, ""), 10);
    const s   = num > 55000 ? 9.1 : num > 35000 ? 7.4 : 5.5;
    const sev = s >= 9 ? "CRITICAL" : s >= 7 ? "HIGH" : s >= 4 ? "MEDIUM" : "LOW";
    return { id, s, sev };
  });
}

function shuffle(arr) {
  const a = [...arr];
  for (let i = a.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}

// Active filter options (null = all)
const FILTERS = [
  { key:null,         label:"ALL DEVICES",  icon:"⬡" },
  { key:"CAMERA",     label:"CAMERAS",      icon:"📷" },
  { key:"INDUSTRIAL", label:"INDUSTRIAL",   icon:"🏭" },
  { key:"ROUTER",     label:"ROUTERS",      icon:"📡" },
  { key:"DATABASE",   label:"DATABASES",    icon:"💾" },
  { key:"RDP",        label:"RDP",          icon:"🖥"  },
  { key:"PRINTER",    label:"PRINTERS",     icon:"🖨"  },
  { key:"NAS",        label:"NAS",          icon:"🗄"  },
];

export default function IPScanner() {
  const { addTarget, addPort, addCve, addFinding } = useWorkspace();

  const [running,  setRunning]  = useState(false);
  const [devices,  setDevices]  = useState([]);
  const [selected, setSelected] = useState(null);
  const [feed,     setFeed]     = useState([]);
  const [attacks,  setAttacks]  = useState([]);
  const [filter,   setFilter]   = useState(null);  // device type filter
  const [stats,    setStats]    = useState({ hosts:0, vulns:0, critical:0, cameras:0, industrial:0 });

  const containerRef = useRef(null);
  const [dims, setDims] = useState({ w:900, h:520 });
  const queueRef  = useRef([]);
  const abortRef  = useRef(null);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const ro = new ResizeObserver(([e]) => setDims({ w:e.contentRect.width, h:e.contentRect.height }));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  function pushSignal(sig) {
    setFeed(prev => [sig, ...prev].slice(0, 100));
  }

  async function fetchIP(ip, signal) {
    try {
      const [shodan, ipinfo, otx] = await Promise.all([
        shodanLookup(ip, signal).catch(() => null),
        ipinfoLookup(ip, signal).catch(() => null),
        otxIPLookup(ip, signal).catch(() => null),
      ]);

      if (!shodan?.ports?.length && !shodan?.vulns?.length) return;

      const loc  = ipinfo?.loc?.split(",").map(Number) || [otx?.lat ?? 0, otx?.lng ?? 0];
      const lat  = loc[0] || 0;
      const lng  = loc[1] || 0;
      if (!lat && !lng) return;

      const org     = ipinfo?.org?.replace(/^AS\d+\s+/, "") || "Unknown";
      const cc      = ipinfo?.country || otx?.countryCode || "??";
      const city    = ipinfo?.city || otx?.city || null;
      const vulns   = mapVulns(shodan?.vulns || []);
      const open    = (shodan?.ports || []).map(mapPort);
      const devType = classifyDevice(shodan?.cpes || [], shodan?.ports || []);
      const typeInfo = DEVICE_TYPES[devType];

      let score = 100;
      score -= vulns.filter(v => v.sev === "CRITICAL").length * 15;
      score -= vulns.filter(v => v.sev === "HIGH").length * 8;
      score -= open.filter(p => p.r === "critical").length * 8;
      score = Math.max(0, Math.min(100, Math.round(score)));

      const device = {
        ip, lat, lng, cc, city, org, open, vulns, score,
        devType, typeColor: typeInfo.color, typeIcon: typeInfo.icon, typeLabel: typeInfo.label,
        isReal:true, honeypot:(shodan?.tags||[]).includes("honeypot"),
        dev:{ icon:typeInfo.icon, type:typeInfo.label },
        ts: Date.now(),
      };

      setDevices(prev => {
        const idx = prev.findIndex(d => d.ip === ip);
        const next = idx >= 0 ? prev.map((d,i) => i===idx ? device : d) : [...prev.slice(-79), device];

        // Attack arc
        if (next.length > 1) {
          const src = next[Math.floor(Math.random() * (next.length - 1))];
          if (src.ip !== ip) {
            setAttacks(a => [...a.slice(-20), { fromLat:src.lat, fromLng:src.lng, toLat:lat, toLng:lng, sev:vulns[0]?.sev||"LOW" }]);
          }
        }
        return next;
      });

      setStats(s => ({
        hosts:      s.hosts + 1,
        vulns:      s.vulns + vulns.length,
        critical:   s.critical + vulns.filter(v => v.sev === "CRITICAL").length,
        cameras:    s.cameras + (devType === "CAMERA" ? 1 : 0),
        industrial: s.industrial + (devType === "INDUSTRIAL" ? 1 : 0),
      }));

      // Push to signal feed
      pushSignal({
        ip, cc, city, org, devType,
        typeIcon:  typeInfo.icon,
        typeColor: typeInfo.color,
        typeLabel: typeInfo.label,
        vulnCount: vulns.length,
        topVuln:   vulns[0] || null,
        openCount: open.length,
        topPort:   open[0]?.port || null,
        score,
        ts: new Date().toLocaleTimeString("es", { hour:"2-digit", minute:"2-digit", second:"2-digit" }),
      });

      // Workspace
      vulns.slice(0, 3).forEach(v => addCve({ cveId:v.id, targetId:ip, cvss:v.s, severity:v.sev }));
      open.slice(0, 5).forEach(p => addPort({ targetId:ip, port:p.port, service:p.n, risk:p.r }));
      addTarget({ value:ip, type:"ip", addedFrom:"scanner" });

      if (devType === "CAMERA" || devType === "INDUSTRIAL" || vulns.some(v => v.sev === "CRITICAL")) {
        addFinding({
          targetId:ip, type:"IP Scan",
          label:`${typeInfo.label} · ${cc}${vulns.length>0?` · ${vulns.length} CVEs`:""}`,
          severity: devType === "INDUSTRIAL" ? "CRITICAL" : devType === "CAMERA" ? "HIGH" : vulns[0]?.sev || "LOW",
          detail:`${ip} — ${open.map(p=>p.port).slice(0,4).join(", ")}`,
          source:"IP Scanner",
        });
      }
    } catch (err) {
      if (err.name === "AbortError") throw err;
    }
  }

  async function runQueue(signal) {
    while (true) {
      if (signal.aborted) return;
      if (queueRef.current.length === 0) queueRef.current = shuffle(SEED_POOL);
      const ip = queueRef.current.shift();
      await fetchIP(ip, signal).catch(e => { if (e.name === "AbortError") throw e; });
      if (signal.aborted) return;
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

  // Filtered views
  const filteredFeed    = filter ? feed.filter(s => s.devType === filter) : feed;
  const filteredDevices = filter ? devices.filter(d => d.devType === filter) : devices;
  const selectedDevice  = devices.find(d => d.ip === selected);

  const CSS = `
    @keyframes blink{0%,100%{opacity:1}50%{opacity:.25}}
    @keyframes fadeIn{from{opacity:0;transform:translateY(-4px)}to{opacity:1;transform:none}}
    .sig-row{animation:fadeIn .2s ease;}
  `;

  return (
    <div style={{ display:"flex", flexDirection:"column", flex:1, overflow:"hidden", background:"#000" }}>
      <style>{CSS}</style>

      {/* ── TOP BAR ── */}
      <div style={{
        display:"flex", alignItems:"center", gap:12,
        padding:"8px 20px", borderBottom:"1px solid #1a1a1a",
        background:"#000", flexShrink:0, flexWrap:"wrap",
      }}>
        {/* Start/Stop */}
        {!running ? (
          <button onClick={start} style={{
            height:30, padding:"0 16px", borderRadius:5,
            background:"#fff", border:"1px solid #fff",
            color:"#000", fontFamily:"var(--font-mono)", fontSize:10,
            fontWeight:700, letterSpacing:1.5, cursor:"pointer", flexShrink:0,
          }}>▶ START</button>
        ) : (
          <button onClick={stop} style={{
            height:30, padding:"0 16px", borderRadius:5,
            background:"transparent", border:"1px solid #ef4444",
            color:"#ef4444", fontFamily:"var(--font-mono)", fontSize:10,
            fontWeight:700, letterSpacing:1, cursor:"pointer", flexShrink:0,
          }}>■ STOP</button>
        )}

        {running && (
          <div style={{ display:"flex", alignItems:"center", gap:5 }}>
            <span style={{ width:5, height:5, borderRadius:"50%", background:"#22c55e", animation:"blink 1.2s ease-in-out infinite", display:"block" }} />
            <span style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#22c55e", letterSpacing:1 }}>LIVE</span>
          </div>
        )}

        <div style={{ width:1, height:16, background:"#1a1a1a", flexShrink:0 }} />

        {/* Stats */}
        {[
          { l:"HOSTS",      v:stats.hosts,      c:"#fff"     },
          { l:"CVEs",       v:stats.vulns,      c:"#f59e0b"  },
          { l:"CRITICAL",   v:stats.critical,   c:"#ef4444"  },
          { l:"📷 CAMERAS",  v:stats.cameras,    c:"#f97316"  },
          { l:"🏭 SCADA",    v:stats.industrial, c:"#ef4444"  },
        ].map(s => (
          <div key={s.l} style={{ display:"flex", alignItems:"baseline", gap:4, flexShrink:0 }}>
            <span style={{ fontFamily:"var(--font-mono)", fontSize:14, fontWeight:700, color:s.c }}>{s.v}</span>
            <span style={{ fontFamily:"var(--font-mono)", fontSize:7.5, color:"#444", letterSpacing:.5 }}>{s.l}</span>
          </div>
        ))}

        {/* Device type filter */}
        <div style={{ marginLeft:"auto", display:"flex", gap:4, flexWrap:"wrap" }}>
          {FILTERS.map(f => (
            <button key={String(f.key)} onClick={() => setFilter(f.key)} style={{
              height:24, padding:"0 8px", borderRadius:4, flexShrink:0,
              background: filter === f.key ? (f.key ? DEVICE_TYPES[f.key]?.bg : "rgba(255,255,255,.08)") : "transparent",
              border:`1px solid ${filter === f.key ? (f.key ? DEVICE_TYPES[f.key]?.color+"50" : "#282828") : "#1a1a1a"}`,
              color: filter === f.key ? (f.key ? DEVICE_TYPES[f.key]?.color : "#fff") : "#444",
              fontFamily:"var(--font-mono)", fontSize:8, letterSpacing:.5,
              cursor:"pointer", transition:"all .1s",
            }}>
              {f.icon} {f.label}
            </button>
          ))}
        </div>
      </div>

      {/* ── BODY ── */}
      <div style={{ display:"flex", flex:1, overflow:"hidden" }}>

        {/* Globe */}
        <div ref={containerRef} style={{ flex:1, overflow:"hidden", position:"relative" }}>
          <GlobeMap
            devices={filteredDevices}
            selected={selected}
            onSelect={ip => setSelected(ip)}
            attacks={filter ? [] : attacks}
            width={dims.w}
            height={dims.h}
          />

          {/* Empty overlay */}
          {!running && devices.length === 0 && (
            <div style={{ position:"absolute", inset:0, display:"flex", alignItems:"center", justifyContent:"center", pointerEvents:"none" }}>
              <div style={{ textAlign:"center" }}>
                <div style={{ fontFamily:"var(--font-mono)", fontSize:11, color:"#222", letterSpacing:2, marginBottom:6 }}>FEED OFFLINE</div>
                <div style={{ fontSize:11, color:"#111" }}>Press START to receive threat signals</div>
              </div>
            </div>
          )}

          {/* Device type legend — bottom left */}
          {devices.length > 0 && (
            <div style={{
              position:"absolute", bottom:8, left:12,
              display:"flex", gap:8, flexWrap:"wrap",
              pointerEvents:"none",
            }}>
              {Object.entries(DEVICE_TYPES).filter(([k]) => devices.some(d => d.devType === k)).map(([k, v]) => (
                <div key={k} style={{ display:"flex", alignItems:"center", gap:4, opacity:.8 }}>
                  <span style={{ width:5, height:5, borderRadius:"50%", background:v.color, flexShrink:0 }} />
                  <span style={{ fontFamily:"var(--font-mono)", fontSize:7.5, color:v.color, letterSpacing:.5 }}>{v.label}</span>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* ── RIGHT PANEL ── */}
        <div style={{ width:320, flexShrink:0, borderLeft:"1px solid #1a1a1a", display:"flex", flexDirection:"column", background:"#000", overflow:"hidden" }}>

          {/* Panel tabs */}
          <div style={{ display:"flex", borderBottom:"1px solid #1a1a1a", flexShrink:0 }}>
            {["SIGNALS","HOST DETAIL"].map((t,i) => (
              <div key={t} style={{
                flex:1, padding:"9px 0", textAlign:"center",
                fontFamily:"var(--font-mono)", fontSize:9, letterSpacing:.5,
                color:(i===0&&!selectedDevice)||(i===1&&selectedDevice)?"#fff":"#444",
                borderBottom:(i===0&&!selectedDevice)||(i===1&&selectedDevice)?"1px solid #fff":"1px solid transparent",
                cursor:"pointer", marginBottom:-1, transition:"color .1s",
              }} onClick={() => i===0&&setSelected(null)}>
                {t}
                {i===0 && filteredFeed.length>0 && (
                  <span style={{ marginLeft:5, fontFamily:"var(--font-mono)", fontSize:7.5, background:"#22c55e", color:"#000", borderRadius:3, padding:"1px 4px", fontWeight:700 }}>
                    {filteredFeed.length}
                  </span>
                )}
              </div>
            ))}
          </div>

          {/* SIGNALS TAB */}
          {!selectedDevice && (
            <div style={{ flex:1, overflowY:"auto" }}>
              {filteredFeed.length === 0 ? (
                <div style={{ flex:1, display:"flex", flexDirection:"column", alignItems:"center", justifyContent:"center", gap:8, padding:40 }}>
                  <span style={{ fontSize:24 }}>{filter ? DEVICE_TYPES[filter]?.icon : "⬡"}</span>
                  <div style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#333", letterSpacing:1, textAlign:"center" }}>
                    {running ? (filter ? `SCANNING FOR ${filter}S…` : "SCANNING NETWORK…") : "NO SIGNALS YET"}
                  </div>
                </div>
              ) : (
                filteredFeed.map((sig, i) => (
                  <div
                    key={i}
                    className="sig-row"
                    onClick={() => setSelected(sig.ip)}
                    style={{
                      padding:"10px 14px", borderBottom:"1px solid #0a0a0a",
                      cursor:"pointer", transition:"background .1s",
                      borderLeft:`2px solid ${sig.typeColor || "#444"}`,
                    }}
                    onMouseEnter={e => e.currentTarget.style.background="#0a0a0a"}
                    onMouseLeave={e => e.currentTarget.style.background="transparent"}
                  >
                    {/* Device type + CVE badge */}
                    <div style={{ display:"flex", alignItems:"center", gap:6, marginBottom:5 }}>
                      <span style={{ fontSize:13 }}>{sig.typeIcon}</span>
                      <span style={{
                        fontFamily:"var(--font-mono)", fontSize:8, fontWeight:700,
                        color:sig.typeColor, background:`${sig.typeColor}18`,
                        border:`1px solid ${sig.typeColor}30`,
                        borderRadius:3, padding:"1px 6px", letterSpacing:.5,
                      }}>{sig.typeLabel}</span>

                      {sig.topVuln && (
                        <span style={{
                          marginLeft:"auto", fontFamily:"var(--font-mono)", fontSize:7.5, fontWeight:700,
                          color:SEV_COLOR[sig.topVuln.sev]||"#444",
                          background:SEV_BG[sig.topVuln.sev]||"#111",
                          border:`1px solid ${SEV_COLOR[sig.topVuln.sev]||"#444"}30`,
                          borderRadius:3, padding:"1px 5px",
                        }}>{sig.topVuln.sev}</span>
                      )}
                    </div>

                    {/* IP + meta */}
                    <div style={{ fontFamily:"var(--font-mono)", fontSize:10, fontWeight:600, color:"#fff", marginBottom:3 }}>{sig.ip}</div>
                    <div style={{ display:"flex", gap:5, alignItems:"center" }}>
                      <span style={{ fontFamily:"var(--font-mono)", fontSize:8.5, color:"#444" }}>{sig.cc}</span>
                      {sig.city && <span style={{ fontSize:8.5, color:"#333" }}>· {sig.city}</span>}
                      {sig.topPort && <span style={{ fontFamily:"var(--font-mono)", fontSize:8.5, color:"#333" }}>· :{sig.topPort}</span>}
                      {sig.vulnCount > 0 && <span style={{ fontFamily:"var(--font-mono)", fontSize:8.5, color:"#f59e0b" }}>· {sig.vulnCount}V</span>}
                    </div>
                    {sig.org && sig.org !== "Unknown" && (
                      <div style={{ fontSize:8.5, color:"#2a2a2a", marginTop:2, overflow:"hidden", whiteSpace:"nowrap", textOverflow:"ellipsis" }}>{sig.org.slice(0,36)}</div>
                    )}
                    <div style={{ fontFamily:"var(--font-mono)", fontSize:7.5, color:"#1a1a1a", marginTop:2 }}>{sig.ts}</div>
                  </div>
                ))
              )}
            </div>
          )}

          {/* HOST DETAIL TAB */}
          {selectedDevice && (
            <div style={{ flex:1, overflowY:"auto" }}>

              {/* Host header */}
              <div style={{ padding:"14px 16px", borderBottom:"1px solid #111" }}>
                <div style={{ display:"flex", alignItems:"center", gap:10, marginBottom:10 }}>
                  <div style={{ fontSize:28, flexShrink:0 }}>{selectedDevice.typeIcon}</div>
                  <div style={{ flex:1, minWidth:0 }}>
                    <div style={{ fontFamily:"var(--font-mono)", fontSize:11, fontWeight:700, color:"#fff" }}>{selectedDevice.ip}</div>
                    <div style={{
                      fontFamily:"var(--font-mono)", fontSize:8, fontWeight:700,
                      color:selectedDevice.typeColor, letterSpacing:.5, marginTop:2,
                    }}>{selectedDevice.typeLabel}</div>
                    <div style={{ fontSize:9.5, color:"#333", marginTop:2, overflow:"hidden", textOverflow:"ellipsis", whiteSpace:"nowrap" }}>
                      {[selectedDevice.cc, selectedDevice.city, selectedDevice.org?.slice(0,20)].filter(Boolean).join(" · ")}
                    </div>
                  </div>
                  <div style={{ textAlign:"center", flexShrink:0 }}>
                    <div style={{
                      fontFamily:"var(--font-mono)", fontSize:18, fontWeight:700,
                      color: selectedDevice.score>=70?"#22c55e":selectedDevice.score>=40?"#f59e0b":"#ef4444",
                    }}>{selectedDevice.score}</div>
                    <div style={{ fontFamily:"var(--font-mono)", fontSize:7, color:"#444", letterSpacing:1 }}>SCORE</div>
                  </div>
                </div>
                <button onClick={() => setSelected(null)} style={{
                  width:"100%", height:24, borderRadius:4,
                  background:"transparent", border:"1px solid #1a1a1a",
                  color:"#444", fontFamily:"var(--font-mono)", fontSize:8,
                  letterSpacing:.5, cursor:"pointer",
                }}>← BACK TO SIGNALS</button>
              </div>

              {/* Open ports */}
              {selectedDevice.open?.length > 0 && (
                <div style={{ padding:"10px 16px", borderBottom:"1px solid #111" }}>
                  <div style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#444", letterSpacing:1, marginBottom:6 }}>
                    OPEN PORTS · {selectedDevice.open.length}
                  </div>
                  <div style={{ display:"flex", flexWrap:"wrap", gap:5 }}>
                    {selectedDevice.open.map(p => (
                      <span key={p.port} style={{
                        fontFamily:"var(--font-mono)", fontSize:10, fontWeight:600,
                        padding:"3px 8px", borderRadius:4,
                        background: p.r==="critical"?"rgba(239,68,68,.1)":p.r==="high"?"rgba(249,115,22,.1)":"#0a0a0a",
                        border:`1px solid ${p.r==="critical"?"rgba(239,68,68,.25)":p.r==="high"?"rgba(249,115,22,.25)":"#1a1a1a"}`,
                        color: p.r==="critical"?"#ef4444":p.r==="high"?"#f97316":"#666",
                      }}>{p.port}</span>
                    ))}
                  </div>
                </div>
              )}

              {/* CVEs */}
              {selectedDevice.vulns?.length > 0 ? (
                <div style={{ padding:"10px 16px" }}>
                  <div style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#444", letterSpacing:1, marginBottom:6 }}>
                    VULNERABILITIES · {selectedDevice.vulns.length}
                  </div>
                  <div style={{ display:"flex", flexDirection:"column", gap:5 }}>
                    {selectedDevice.vulns.sort((a,b)=>b.s-a.s).map(v => (
                      <div key={v.id} style={{
                        display:"flex", alignItems:"center", gap:8,
                        padding:"8px 10px", borderRadius:5,
                        background:"#0a0a0a", border:"1px solid #1a1a1a",
                        borderLeft:`2px solid ${SEV_COLOR[v.sev]||"#444"}`,
                      }}>
                        <span style={{ fontFamily:"var(--font-mono)", fontSize:10, fontWeight:700, color:"#fff", flex:1 }}>{v.id}</span>
                        <span style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#444" }}>{v.s.toFixed(1)}</span>
                        <span style={{
                          fontFamily:"var(--font-mono)", fontSize:7.5, fontWeight:700,
                          padding:"1px 5px", borderRadius:3,
                          background:SEV_BG[v.sev]||"#111",
                          color:SEV_COLOR[v.sev]||"#888",
                          border:`1px solid ${SEV_COLOR[v.sev]||"#444"}30`,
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

          {/* All targets */}
          {devices.length > 0 && (
            <div style={{ borderTop:"1px solid #1a1a1a", maxHeight:160, overflowY:"auto", flexShrink:0 }}>
              <div style={{ fontFamily:"var(--font-mono)", fontSize:7.5, color:"#333", letterSpacing:1, padding:"6px 16px 4px" }}>
                ALL TARGETS · {filteredDevices.length}
              </div>
              {filteredDevices.map(d => (
                <div
                  key={d.ip}
                  onClick={() => setSelected(d.ip)}
                  style={{
                    display:"flex", alignItems:"center", gap:8,
                    padding:"4px 16px", cursor:"pointer",
                    background: selected===d.ip ? "#0a0a0a" : "transparent",
                    borderLeft: selected===d.ip ? `2px solid ${d.typeColor||"#fff"}` : "2px solid transparent",
                    transition:"all .1s",
                  }}
                  onMouseEnter={e => { if(selected!==d.ip) e.currentTarget.style.background="#0a0a0a"; }}
                  onMouseLeave={e => { if(selected!==d.ip) e.currentTarget.style.background="transparent"; }}
                >
                  <span style={{ fontSize:11, flexShrink:0 }}>{d.typeIcon}</span>
                  <span style={{ fontFamily:"var(--font-mono)", fontSize:9.5, color:selected===d.ip?"#fff":"#888", flex:1 }}>{d.ip}</span>
                  <span style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#333" }}>{d.cc}</span>
                  {d.vulns?.length>0 && <span style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#f59e0b" }}>{d.vulns.length}V</span>}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
