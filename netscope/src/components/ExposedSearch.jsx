import { useState, useRef, useCallback, useEffect } from "react";
import { useWorkspace } from "../context/WorkspaceContext.jsx";
import { shodanLookup, ipinfoLookup } from "../utils/osint.js";

// ── Seed pool of IPs that often have CVEs / interesting services ──────────────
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
  "185.220.100.240","185.220.100.241","185.220.100.242","185.220.100.243",
  "198.20.69.72","198.20.69.73","71.6.146.185","71.6.146.186","71.6.146.187",
  "218.92.0.1","59.63.188.1","60.191.0.1","1.180.0.1","8.8.8.8","1.1.1.1",
];

// ── Category definitions ──────────────────────────────────────────────────────
const CATEGORIES = [
  {
    key:"CAMERA",
    icon:"📷",
    label:"Cameras",
    desc:"RTSP feeds, IP cams, NVR systems",
    color:"#f97316",
    bg:"rgba(249,115,22,.08)",
    ports:[554, 8554, 37777, 34567],
    cpeHints:["hikvision","dahua","axis","foscam","mobotix","vivotek","amcrest","reolink","pelco","hanwha"],
    shodan:`has_screenshot:true webcam`,
  },
  {
    key:"INDUSTRIAL",
    icon:"🏭",
    label:"Industrial / SCADA",
    desc:"Modbus, S7, BACnet, EtherNet/IP",
    color:"#ef4444",
    bg:"rgba(239,68,68,.08)",
    ports:[502, 102, 47808, 20000, 44818, 4840],
    cpeHints:["schneider","siemens","rockwell","allen-bradley","abb","honeywell","ge","omron","beckhoff"],
    shodan:`port:502 OR port:102 OR port:47808`,
  },
  {
    key:"ROUTER",
    icon:"📡",
    label:"Routers / Switches",
    desc:"Exposed management interfaces",
    color:"#8b5cf6",
    bg:"rgba(139,92,246,.08)",
    ports:[23, 161, 8080, 8443],
    cpeHints:["cisco","mikrotik","tp-link","dlink","netgear","asus","ubiquiti","openwrt"],
    shodan:`port:23 OR port:161`,
  },
  {
    key:"DATABASE",
    icon:"💾",
    label:"Databases",
    desc:"MySQL, PostgreSQL, MongoDB, Redis",
    color:"#3b82f6",
    bg:"rgba(59,130,246,.08)",
    ports:[3306, 5432, 27017, 6379, 1521, 1433, 9200, 5984],
    cpeHints:["mysql","postgresql","mongodb","redis","elasticsearch","couchdb","mssql"],
    shodan:`port:27017 OR port:6379`,
  },
  {
    key:"RDP",
    icon:"🖥",
    label:"RDP Exposed",
    desc:"Remote Desktop Protocol open to internet",
    color:"#ec4899",
    bg:"rgba(236,72,153,.08)",
    ports:[3389],
    cpeHints:["windows","remote desktop","rdp","terminal services"],
    shodan:`port:3389`,
  },
  {
    key:"PRINTER",
    icon:"🖨",
    label:"Printers",
    desc:"Network printers, IPP, JetDirect",
    color:"#06b6d4",
    bg:"rgba(6,182,212,.08)",
    ports:[9100, 631, 515],
    cpeHints:["hp laserjet","xerox","brother","lexmark","canon","kyocera","ricoh","epson"],
    shodan:`port:9100 OR port:631`,
  },
  {
    key:"NAS",
    icon:"🗄",
    label:"NAS / Storage",
    desc:"Synology, QNAP, Plex exposed",
    color:"#f59e0b",
    bg:"rgba(245,158,11,.08)",
    ports:[5000, 32400, 8081, 5001],
    cpeHints:["synology","qnap","western digital","wd mycloud","netgear readynas","freenas","openmediavault"],
    shodan:`product:synology OR product:qnap`,
  },
  {
    key:"SSH",
    icon:"🔒",
    label:"SSH Hosts",
    desc:"Default / password-auth SSH servers",
    color:"#6b7280",
    bg:"rgba(107,114,128,.08)",
    ports:[22],
    cpeHints:["openssh","dropbear"],
    shodan:`port:22`,
  },
];

// ── Helpers ───────────────────────────────────────────────────────────────────
function matchesCategory(cat, cpes = [], ports = []) {
  const c = cpes.join(" ").toLowerCase();
  const hintHit = cat.cpeHints.some(h => c.includes(h));
  const portHit = ports.some(p => cat.ports.includes(p));
  return hintHit || portHit;
}

function shuffle(arr) {
  const a = [...arr];
  for (let i = a.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}

const SEV_COLOR = { CRITICAL:"#ef4444", HIGH:"#f97316", MEDIUM:"#f59e0b", LOW:"#3b82f6" };

function mapVulns(ids = []) {
  return ids.slice(0, 12).map(id => {
    const num = parseInt((id.split("-")[2]||"0").replace(/\D/g,""), 10);
    const s   = num > 55000 ? 9.1 : num > 35000 ? 7.4 : 5.5;
    return { id, s, sev: s>=9?"CRITICAL":s>=7?"HIGH":s>=4?"MEDIUM":"LOW" };
  });
}

// ── DeviceCard ────────────────────────────────────────────────────────────────
function DeviceCard({ device, cat, onAdd }) {
  const [expanded, setExpanded] = useState(false);
  const topVuln = device.vulns?.[0];

  return (
    <div
      style={{
        background:"#0a0a0a", border:"1px solid #1a1a1a",
        borderRadius:8, overflow:"hidden",
        borderLeft:`2px solid ${cat.color}`,
        transition:"border-color .1s",
      }}
      onMouseEnter={e => e.currentTarget.style.borderLeftColor = cat.color}
    >
      {/* Card header */}
      <div
        onClick={() => setExpanded(v => !v)}
        style={{ padding:"12px 14px", cursor:"pointer", display:"flex", alignItems:"flex-start", gap:12 }}
      >
        <span style={{ fontSize:22, flexShrink:0, lineHeight:1 }}>{cat.icon}</span>

        <div style={{ flex:1, minWidth:0 }}>
          {/* IP + score */}
          <div style={{ display:"flex", alignItems:"center", gap:8, marginBottom:4 }}>
            <span style={{ fontFamily:"var(--font-mono)", fontSize:12, fontWeight:700, color:"#fff" }}>{device.ip}</span>
            {topVuln && (
              <span style={{
                fontFamily:"var(--font-mono)", fontSize:7.5, fontWeight:700,
                padding:"1px 5px", borderRadius:3,
                color:SEV_COLOR[topVuln.sev], background:`${SEV_COLOR[topVuln.sev]}14`,
                border:`1px solid ${SEV_COLOR[topVuln.sev]}30`,
              }}>{topVuln.sev}</span>
            )}
            <span style={{ marginLeft:"auto", fontFamily:"var(--font-mono)", fontSize:11, fontWeight:700,
              color: device.score>=70?"#22c55e":device.score>=40?"#f59e0b":"#ef4444" }}>
              {device.score}
            </span>
          </div>

          {/* Meta */}
          <div style={{ display:"flex", gap:6, flexWrap:"wrap" }}>
            <span style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#444", background:"#111", border:"1px solid #1a1a1a", borderRadius:3, padding:"1px 5px" }}>
              {device.cc || "??"}
            </span>
            {device.city && (
              <span style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#333", background:"#111", border:"1px solid #1a1a1a", borderRadius:3, padding:"1px 5px" }}>
                {device.city}
              </span>
            )}
            {device.open?.slice(0, 5).map(p => (
              <span key={p} style={{ fontFamily:"var(--font-mono)", fontSize:9, color:cat.color, background:cat.bg, border:`1px solid ${cat.color}30`, borderRadius:3, padding:"1px 5px" }}>
                :{p}
              </span>
            ))}
            {device.vulns?.length > 0 && (
              <span style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#f59e0b", background:"rgba(245,158,11,.08)", border:"1px solid rgba(245,158,11,.2)", borderRadius:3, padding:"1px 5px" }}>
                {device.vulns.length} CVE{device.vulns.length>1?"s":""}
              </span>
            )}
          </div>

          {/* Org */}
          {device.org && device.org !== "Unknown" && (
            <div style={{ marginTop:4, fontSize:9.5, color:"#282828", overflow:"hidden", textOverflow:"ellipsis", whiteSpace:"nowrap" }}>
              {device.org.slice(0, 50)}
            </div>
          )}
        </div>

        {/* Expand chevron */}
        <span style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#333", flexShrink:0, marginTop:2 }}>
          {expanded ? "▲" : "▼"}
        </span>
      </div>

      {/* Expanded CVE list */}
      {expanded && device.vulns?.length > 0 && (
        <div style={{ padding:"0 14px 12px", borderTop:"1px solid #111" }}>
          <div style={{ fontFamily:"var(--font-mono)", fontSize:7.5, color:"#333", letterSpacing:1, margin:"10px 0 6px" }}>
            VULNERABILITIES
          </div>
          <div style={{ display:"flex", flexDirection:"column", gap:4 }}>
            {device.vulns.sort((a,b)=>b.s-a.s).map(v => (
              <div key={v.id} style={{
                display:"flex", alignItems:"center", gap:8,
                padding:"6px 10px", borderRadius:5,
                background:"#111", border:"1px solid #1a1a1a",
                borderLeft:`2px solid ${SEV_COLOR[v.sev]||"#444"}`,
              }}>
                <span style={{ fontFamily:"var(--font-mono)", fontSize:10, color:"#fff", flex:1 }}>{v.id}</span>
                <span style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#333" }}>{v.s.toFixed(1)}</span>
                <span style={{
                  fontFamily:"var(--font-mono)", fontSize:7.5, fontWeight:700,
                  padding:"1px 4px", borderRadius:3,
                  color:SEV_COLOR[v.sev], background:`${SEV_COLOR[v.sev]}14`,
                }}>{v.sev}</span>
              </div>
            ))}
          </div>

          <button
            onClick={() => onAdd(device)}
            style={{
              marginTop:10, width:"100%", height:28, borderRadius:5,
              background:"transparent", border:`1px solid ${cat.color}30`,
              color:cat.color, fontFamily:"var(--font-mono)", fontSize:8,
              letterSpacing:.5, cursor:"pointer",
              transition:"all .1s",
            }}
            onMouseEnter={e => { e.currentTarget.style.background=cat.bg; }}
            onMouseLeave={e => { e.currentTarget.style.background="transparent"; }}
          >
            + ADD TO WORKSPACE
          </button>
        </div>
      )}
    </div>
  );
}

// ── Main component ────────────────────────────────────────────────────────────
export default function ExposedSearch() {
  const { addTarget, addPort, addCve, addFinding } = useWorkspace();

  const [activeKey, setActiveKey] = useState(null);
  const [scanning,  setScanning]  = useState(false);
  const [results,   setResults]   = useState([]);
  const [scanned,   setScanned]   = useState(0);
  const [total,     setTotal]     = useState(0);

  const abortRef = useRef(null);
  const queueRef = useRef([]);

  const activeCat = CATEGORIES.find(c => c.key === activeKey);

  async function scanIP(ip, cat, signal) {
    const [shodan, ipinfo] = await Promise.all([
      shodanLookup(ip, signal).catch(() => null),
      ipinfoLookup(ip, signal).catch(() => null),
    ]);

    if (!shodan?.ports?.length && !shodan?.vulns?.length) return;
    if (!matchesCategory(cat, shodan?.cpes || [], shodan?.ports || [])) return;

    const loc   = ipinfo?.loc?.split(",").map(Number) || [0, 0];
    const vulns = mapVulns(shodan?.vulns || []);
    const open  = shodan?.ports || [];
    const org   = ipinfo?.org?.replace(/^AS\d+\s+/,"") || "Unknown";

    let score = 100;
    score -= vulns.filter(v=>v.sev==="CRITICAL").length * 15;
    score -= vulns.filter(v=>v.sev==="HIGH").length * 8;
    score = Math.max(0, Math.min(100, Math.round(score)));

    return {
      ip, cc:ipinfo?.country||"??", city:ipinfo?.city||null,
      org, open, vulns, score,
      lat:loc[0]||0, lng:loc[1]||0,
    };
  }

  async function runScan(cat) {
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    const pool = shuffle(SEED_POOL);
    setTotal(pool.length);
    setScanned(0);
    setResults([]);

    for (const ip of pool) {
      if (ctrl.signal.aborted) break;
      try {
        const device = await scanIP(ip, cat, ctrl.signal);
        setScanned(s => s + 1);
        if (device) setResults(prev => [device, ...prev]);
      } catch (e) {
        if (e.name === "AbortError") break;
      }
      await new Promise(r => setTimeout(r, 1200 + Math.random() * 1000));
    }

    if (!ctrl.signal.aborted) setScanning(false);
  }

  function selectCategory(key) {
    abortRef.current?.abort();
    setActiveKey(key);
    setScanning(true);
    setResults([]);
    setScanned(0);
    const cat = CATEGORIES.find(c => c.key === key);
    runScan(cat).catch(() => {});
  }

  function stopScan() {
    abortRef.current?.abort();
    setScanning(false);
  }

  useEffect(() => () => abortRef.current?.abort(), []);

  function addDeviceToWorkspace(device) {
    addTarget({ value:device.ip, type:"ip", addedFrom:"exposed-search" });
    device.open.slice(0, 5).forEach(p => addPort({ targetId:device.ip, port:p, service:"", risk:"high" }));
    device.vulns.slice(0, 3).forEach(v => addCve({ cveId:v.id, targetId:device.ip, cvss:v.s, severity:v.sev }));
    if (device.vulns.some(v=>v.sev==="CRITICAL")||activeKey==="CAMERA"||activeKey==="INDUSTRIAL") {
      addFinding({
        targetId:device.ip, type:"Exposed Search",
        label:`${activeCat?.label} · ${device.cc}${device.vulns.length>0?` · ${device.vulns.length} CVEs`:""}`,
        severity:device.vulns[0]?.sev||"HIGH",
        detail:`${device.ip} — ports: ${device.open.slice(0,4).join(", ")}`,
        source:"Exposed Search",
      });
    }
  }

  const pct = total > 0 ? Math.round((scanned / total) * 100) : 0;

  const CSS = `@keyframes pulse{0%,100%{opacity:1}50%{opacity:.3}}`;

  return (
    <div style={{ display:"flex", flexDirection:"column", flex:1, overflow:"hidden", background:"#000" }}>
      <style>{CSS}</style>

      {/* ── CATEGORY SELECTOR ── */}
      <div style={{ padding:"16px 20px", borderBottom:"1px solid #1a1a1a", flexShrink:0 }}>
        <div style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#444", letterSpacing:2, marginBottom:12 }}>
          SELECT DEVICE CATEGORY TO SEARCH
        </div>
        <div style={{ display:"flex", gap:8, flexWrap:"wrap" }}>
          {CATEGORIES.map(cat => (
            <button
              key={cat.key}
              onClick={() => selectCategory(cat.key)}
              style={{
                display:"flex", flexDirection:"column", alignItems:"flex-start",
                gap:4, padding:"12px 14px", borderRadius:8, cursor:"pointer",
                width:148, flexShrink:0,
                background: activeKey === cat.key ? cat.bg : "#0a0a0a",
                border:`1px solid ${activeKey === cat.key ? cat.color+"60" : "#1a1a1a"}`,
                transition:"all .15s",
              }}
              onMouseEnter={e => { if (activeKey!==cat.key) { e.currentTarget.style.borderColor=cat.color+"30"; e.currentTarget.style.background="#0d0d0d"; } }}
              onMouseLeave={e => { if (activeKey!==cat.key) { e.currentTarget.style.borderColor="#1a1a1a"; e.currentTarget.style.background="#0a0a0a"; } }}
            >
              <div style={{ display:"flex", alignItems:"center", gap:7, width:"100%" }}>
                <span style={{ fontSize:18, lineHeight:1 }}>{cat.icon}</span>
                <span style={{
                  fontFamily:"var(--font-mono)", fontSize:9.5, fontWeight:700,
                  color: activeKey === cat.key ? cat.color : "#666",
                  letterSpacing:.5, lineHeight:1.2,
                }}>{cat.label}</span>
              </div>
              <div style={{ fontSize:9, color:"#333", lineHeight:1.4, textAlign:"left" }}>{cat.desc}</div>
              <div style={{ display:"flex", flexWrap:"wrap", gap:3, marginTop:2 }}>
                {cat.ports.slice(0, 3).map(p => (
                  <span key={p} style={{
                    fontFamily:"var(--font-mono)", fontSize:7.5,
                    padding:"0 4px", borderRadius:3,
                    color:activeKey===cat.key?cat.color:"#333",
                    background:activeKey===cat.key?cat.bg:"#111",
                    border:`1px solid ${activeKey===cat.key?cat.color+"30":"#1a1a1a"}`,
                  }}>:{p}</span>
                ))}
                {cat.ports.length > 3 && (
                  <span style={{ fontFamily:"var(--font-mono)", fontSize:7.5, color:"#222" }}>+{cat.ports.length-3}</span>
                )}
              </div>
            </button>
          ))}
        </div>
      </div>

      {/* ── RESULTS AREA ── */}
      <div style={{ flex:1, display:"flex", flexDirection:"column", overflow:"hidden" }}>
        {!activeKey ? (
          /* Empty state */
          <div style={{ flex:1, display:"flex", flexDirection:"column", alignItems:"center", justifyContent:"center", gap:12 }}>
            <div style={{ width:60, height:60, borderRadius:14, background:"#0a0a0a", border:"1px solid #1a1a1a", display:"flex", alignItems:"center", justifyContent:"center", fontSize:28 }}>⬡</div>
            <div style={{ fontFamily:"var(--font-mono)", fontSize:11, color:"#222", letterSpacing:2 }}>SELECT A CATEGORY</div>
            <div style={{ fontSize:11, color:"#161616", textAlign:"center", maxWidth:340, lineHeight:1.6 }}>
              Choose a device type above to begin scanning for exposed systems. All results use public OSINT sources only.
            </div>
          </div>
        ) : (
          <>
            {/* Scan status bar */}
            <div style={{
              padding:"8px 20px", borderBottom:"1px solid #1a1a1a",
              display:"flex", alignItems:"center", gap:16, flexShrink:0,
            }}>
              <div style={{ display:"flex", alignItems:"center", gap:8 }}>
                <span style={{ fontSize:16 }}>{activeCat?.icon}</span>
                <span style={{ fontFamily:"var(--font-mono)", fontSize:10, fontWeight:700, color:activeCat?.color }}>
                  {activeCat?.label.toUpperCase()}
                </span>
                {scanning && (
                  <span style={{ width:5, height:5, borderRadius:"50%", background:"#22c55e", animation:"pulse 1.2s ease-in-out infinite", display:"block" }} />
                )}
              </div>

              {/* Progress */}
              {scanning && (
                <div style={{ flex:1, display:"flex", alignItems:"center", gap:10 }}>
                  <div style={{ flex:1, height:2, background:"#1a1a1a", borderRadius:1, overflow:"hidden" }}>
                    <div style={{ height:"100%", width:`${pct}%`, background:activeCat?.color, transition:"width .3s" }} />
                  </div>
                  <span style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#444", flexShrink:0 }}>{scanned}/{total}</span>
                </div>
              )}

              {/* Result count */}
              <div style={{ display:"flex", alignItems:"baseline", gap:4, flexShrink:0 }}>
                <span style={{ fontFamily:"var(--font-mono)", fontSize:16, fontWeight:700, color: results.length > 0 ? activeCat?.color : "#222" }}>
                  {results.length}
                </span>
                <span style={{ fontFamily:"var(--font-mono)", fontSize:7.5, color:"#333", letterSpacing:.5 }}>FOUND</span>
              </div>

              {/* Stop/Clear */}
              {scanning ? (
                <button onClick={stopScan} style={{
                  height:26, padding:"0 12px", borderRadius:5,
                  background:"transparent", border:"1px solid #ef4444",
                  color:"#ef4444", fontFamily:"var(--font-mono)", fontSize:8,
                  letterSpacing:.5, cursor:"pointer",
                }}>■ STOP</button>
              ) : (
                <button onClick={() => selectCategory(activeKey)} style={{
                  height:26, padding:"0 12px", borderRadius:5,
                  background:"transparent", border:"1px solid #1a1a1a",
                  color:"#444", fontFamily:"var(--font-mono)", fontSize:8,
                  letterSpacing:.5, cursor:"pointer",
                }}>↺ RESCAN</button>
              )}
            </div>

            {/* Results grid */}
            <div style={{ flex:1, overflowY:"auto", padding:16 }}>
              {results.length === 0 ? (
                <div style={{ display:"flex", flexDirection:"column", alignItems:"center", padding:"60px 0", gap:10 }}>
                  <div style={{ fontFamily:"var(--font-mono)", fontSize:28, color:"#111" }}>
                    {activeCat?.icon}
                  </div>
                  <div style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#222", letterSpacing:1 }}>
                    {scanning ? `SCANNING FOR ${activeCat?.label.toUpperCase()}…` : "NO RESULTS"}
                  </div>
                  {scanning && (
                    <div style={{ fontSize:9.5, color:"#1a1a1a", textAlign:"center", maxWidth:280, lineHeight:1.6 }}>
                      Polling public OSINT sources — classified devices appear as they're found
                    </div>
                  )}
                </div>
              ) : (
                <div style={{
                  display:"grid",
                  gridTemplateColumns:"repeat(auto-fill, minmax(340px, 1fr))",
                  gap:10,
                }}>
                  {results.map(device => (
                    <DeviceCard
                      key={device.ip}
                      device={device}
                      cat={activeCat}
                      onAdd={addDeviceToWorkspace}
                    />
                  ))}
                </div>
              )}
            </div>
          </>
        )}
      </div>

      {/* ── FOOTER ── */}
      <div style={{
        padding:"5px 20px", borderTop:"1px solid #0a0a0a", flexShrink:0,
        display:"flex", alignItems:"center", gap:8,
      }}>
        <span style={{ fontFamily:"var(--font-mono)", fontSize:7.5, color:"#1a1a1a" }}>
          Sources: Shodan InternetDB · ipinfo.io — public APIs, no active scanning — all data is passively collected
        </span>
      </div>
    </div>
  );
}
