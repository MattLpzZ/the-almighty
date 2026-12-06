import { useState, useRef, useCallback, useEffect } from "react";
import GlobeMap from "./components/GlobeMap.jsx";
import { useWorkspace } from "./context/WorkspaceContext.jsx";
import { scanIPReal } from "./utils/osint.js";

const SEV_COLOR = { CRITICAL: "#ef4444", HIGH: "#f97316", MEDIUM: "#f59e0b", LOW: "#3b82f6" };
const SEV_BG    = { CRITICAL: "rgba(239,68,68,.1)", HIGH: "rgba(249,115,22,.1)", MEDIUM: "rgba(245,158,11,.1)", LOW: "rgba(59,130,246,.1)" };

function severityOrder(v) {
  return { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 }[v?.sev] ?? 4;
}

export default function IPScanner() {
  const { addTarget, addPort, addCve, addFinding } = useWorkspace();

  const [input,    setInput]    = useState("");
  const [scanning, setScanning] = useState(false);
  const [devices,  setDevices]  = useState([]);
  const [selected, setSelected] = useState(null);
  const [log,      setLog]      = useState([]);

  const abortRef  = useRef(null);
  const containerRef = useRef(null);
  const [dims, setDims] = useState({ w: 900, h: 560 });

  // Resize observer so globe fills available space
  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const ro = new ResizeObserver(([entry]) => {
      setDims({ w: entry.contentRect.width, h: entry.contentRect.height });
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  function pushLog(msg, type = "info") {
    setLog(prev => [...prev.slice(-29), { msg, type, ts: new Date().toLocaleTimeString("es", { hour:"2-digit", minute:"2-digit", second:"2-digit" }) }]);
  }

  const stopScan = useCallback(() => {
    abortRef.current?.abort();
    abortRef.current = null;
    setScanning(false);
    pushLog("Scan stopped.", "warn");
  }, []);

  const startScan = useCallback(async () => {
    const target = input.trim();
    if (!target || scanning) return;

    abortRef.current = new AbortController();
    setScanning(true);
    pushLog(`Scanning ${target}…`, "info");

    try {
      const result = await scanIPReal(target, { signal: abortRef.current.signal });

      // Add to globe
      setDevices(prev => {
        const existing = prev.findIndex(d => d.ip === result.ip);
        const device = {
          ip:       result.ip,
          lat:      result.lat ?? 0,
          lng:      result.lng ?? 0,
          score:    result.score,
          dev:      result.dev,
          open:     result.open,
          vulns:    result.vulns,
          isReal:   true,
          honeypot: result.honeypot,
          cc:       result.cc,
          org:      result.org,
        };
        return existing >= 0
          ? prev.map((d, i) => (i === existing ? device : d))
          : [...prev, device];
      });
      setSelected(result.ip);

      // Push to workspace
      addTarget({ value: result.ip, type: "ip", addedFrom: "scanner", meta: result });

      result.open.forEach(p =>
        addPort({ targetId: result.ip, port: p.port, service: p.n, risk: p.r })
      );

      result.vulns.forEach(v =>
        addCve({ cveId: v.id, targetId: result.ip, cvss: v.s, severity: v.sev })
      );

      if (result.vulns.length > 0) {
        addFinding({
          targetId: result.ip,
          type:     "IP Scan",
          label:    `${result.vulns.length} vuln${result.vulns.length > 1 ? "s" : ""} found`,
          severity: result.vulns[0].sev,
          detail:   `${result.ip} — ${result.vulns.map(v => v.id).slice(0, 3).join(", ")}`,
          source:   "IP Scanner",
        });
      }

      const portCount = result.open.length;
      const vulnCount = result.vulns.length;
      pushLog(
        `${result.ip} · ${portCount} port${portCount !== 1 ? "s" : ""} · ${vulnCount} vuln${vulnCount !== 1 ? "s" : ""} · score ${result.score}`,
        vulnCount > 0 ? "warn" : "ok"
      );
    } catch (err) {
      if (err.name !== "AbortError") {
        pushLog(`Error: ${err.message}`, "error");
      }
    } finally {
      setScanning(false);
      abortRef.current = null;
    }
  }, [input, scanning, addTarget, addPort, addCve, addFinding]);

  const selectedDevice = devices.find(d => d.ip === selected);

  return (
    <div style={{ display:"flex", flexDirection:"column", flex:1, overflow:"hidden", background:"#000" }}>

      {/* ── SCAN BAR ── */}
      <div style={{
        display:"flex", alignItems:"center", gap:10,
        padding:"10px 20px", borderBottom:"1px solid #1a1a1a",
        background:"#000", flexShrink:0,
      }}>
        <span style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#444", letterSpacing:1.5, whiteSpace:"nowrap" }}>TARGET IP</span>
        <input
          value={input}
          onChange={e => setInput(e.target.value)}
          onKeyDown={e => { if (e.key === "Enter") startScan(); }}
          placeholder="e.g. 45.33.32.156"
          disabled={scanning}
          style={{
            flex:1, maxWidth:340, height:30,
            background:"#0a0a0a", border:"1px solid #282828", borderRadius:5,
            padding:"0 10px", color:"#fff", fontFamily:"var(--font-mono)", fontSize:11,
            outline:"none",
          }}
        />
        {!scanning ? (
          <button
            onClick={startScan}
            disabled={!input.trim()}
            style={{
              height:30, padding:"0 16px", borderRadius:5,
              background: input.trim() ? "#fff" : "#111",
              border: "1px solid " + (input.trim() ? "#fff" : "#282828"),
              color: input.trim() ? "#000" : "#444",
              fontFamily:"var(--font-mono)", fontSize:10, fontWeight:700,
              letterSpacing:1, cursor: input.trim() ? "pointer" : "not-allowed",
              transition:"all .12s", flexShrink:0,
            }}>
            SCAN →
          </button>
        ) : (
          <button
            onClick={stopScan}
            style={{
              height:30, padding:"0 16px", borderRadius:5,
              background:"transparent", border:"1px solid #ef4444",
              color:"#ef4444", fontFamily:"var(--font-mono)", fontSize:10,
              fontWeight:700, letterSpacing:1, cursor:"pointer", flexShrink:0,
            }}>
            STOP ■
          </button>
        )}

        {/* Scanning pulse */}
        {scanning && (
          <div style={{ display:"flex", alignItems:"center", gap:6, fontFamily:"var(--font-mono)", fontSize:9, color:"#f59e0b" }}>
            <span style={{
              width:5, height:5, borderRadius:"50%", background:"#f59e0b",
              animation:"pulse 1s ease-in-out infinite",
            }} />
            SCANNING
          </div>
        )}

        {/* Quick stats */}
        {devices.length > 0 && (
          <div style={{ marginLeft:"auto", display:"flex", gap:16 }}>
            {[
              { label:"HOSTS", val: devices.length },
              { label:"VULNS", val: devices.reduce((acc, d) => acc + (d.vulns?.length ?? 0), 0) },
              { label:"PORTS", val: devices.reduce((acc, d) => acc + (d.open?.length ?? 0), 0) },
            ].map(s => (
              <div key={s.label} style={{ display:"flex", flexDirection:"column", alignItems:"flex-end" }}>
                <span style={{ fontFamily:"var(--font-mono)", fontSize:14, fontWeight:700, color:"#fff", lineHeight:1 }}>{s.val}</span>
                <span style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#444", letterSpacing:1 }}>{s.label}</span>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* ── BODY: GLOBE + PANEL ── */}
      <div style={{ display:"flex", flex:1, overflow:"hidden" }}>

        {/* Globe */}
        <div ref={containerRef} style={{ flex:1, overflow:"hidden", position:"relative" }}>
          <style>{`@keyframes pulse{0%,100%{opacity:1}50%{opacity:.3}}`}</style>
          <GlobeMap
            devices={devices}
            selected={selected}
            onSelect={setSelected}
            attacks={[]}
            width={dims.w}
            height={dims.h}
          />

          {/* Empty state overlay */}
          {devices.length === 0 && !scanning && (
            <div style={{
              position:"absolute", inset:0, display:"flex",
              alignItems:"center", justifyContent:"center",
              pointerEvents:"none",
            }}>
              <div style={{ textAlign:"center", display:"flex", flexDirection:"column", alignItems:"center", gap:8 }}>
                <div style={{ fontFamily:"var(--font-mono)", fontSize:11, color:"#333", letterSpacing:2 }}>
                  NO TARGETS SCANNED
                </div>
                <div style={{ fontSize:11, color:"#1a1a1a" }}>Enter an IP above and press SCAN</div>
              </div>
            </div>
          )}

          {/* Scan log — bottom of globe */}
          {log.length > 0 && (
            <div style={{
              position:"absolute", bottom:0, left:0, right:0,
              padding:"6px 14px", background:"rgba(0,0,0,.85)",
              borderTop:"1px solid #1a1a1a", display:"flex", flexDirection:"column", gap:2,
              maxHeight:72, overflowY:"hidden",
            }}>
              {log.slice(-3).map((l, i) => (
                <div key={i} style={{
                  fontFamily:"var(--font-mono)", fontSize:9,
                  color: l.type === "error" ? "#ef4444" : l.type === "warn" ? "#f59e0b" : l.type === "ok" ? "#22c55e" : "#444",
                  display:"flex", gap:8,
                }}>
                  <span style={{ color:"#333", flexShrink:0 }}>{l.ts}</span>
                  {l.msg}
                </div>
              ))}
            </div>
          )}
        </div>

        {/* ── LATERAL PANEL ── */}
        <div style={{
          width:300, flexShrink:0,
          borderLeft:"1px solid #1a1a1a",
          display:"flex", flexDirection:"column",
          background:"#000", overflow:"hidden",
        }}>

          {/* Panel header */}
          <div style={{
            padding:"12px 16px", borderBottom:"1px solid #1a1a1a", flexShrink:0,
            display:"flex", alignItems:"center", gap:8,
          }}>
            <span style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#444", letterSpacing:1.5 }}>FINDINGS</span>
            {selectedDevice && (
              <span style={{
                marginLeft:"auto", fontFamily:"var(--font-mono)", fontSize:9,
                background:"#111", border:"1px solid #222", borderRadius:3,
                padding:"1px 6px", color:"#888",
              }}>{selectedDevice.ip}</span>
            )}
          </div>

          {!selectedDevice ? (
            /* Empty panel */
            <div style={{
              flex:1, display:"flex", flexDirection:"column",
              alignItems:"center", justifyContent:"center", gap:8,
              padding:24,
            }}>
              <div style={{ width:36, height:36, borderRadius:8, background:"#0a0a0a", border:"1px solid #1a1a1a", display:"flex", alignItems:"center", justifyContent:"center", fontSize:16 }}>⬡</div>
              <div style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#333", letterSpacing:1, textAlign:"center" }}>
                SCAN A TARGET<br />TO SEE RESULTS
              </div>
            </div>
          ) : (
            <div style={{ flex:1, overflowY:"auto", display:"flex", flexDirection:"column", gap:0 }}>

              {/* Host info */}
              <div style={{ padding:"14px 16px", borderBottom:"1px solid #111", display:"flex", flexDirection:"column", gap:6 }}>
                <div style={{ display:"flex", alignItems:"center", gap:8 }}>
                  <div style={{
                    width:32, height:32, borderRadius:6, background:"#0a0a0a",
                    border:"1px solid #1a1a1a", display:"flex", alignItems:"center", justifyContent:"center", fontSize:14, flexShrink:0,
                  }}>{selectedDevice.dev?.icon || "💻"}</div>
                  <div>
                    <div style={{ fontSize:12, fontWeight:600, color:"#fff", fontFamily:"var(--font-mono)" }}>{selectedDevice.ip}</div>
                    <div style={{ fontSize:10, color:"#444" }}>{selectedDevice.dev?.type || "Unknown Host"}</div>
                  </div>

                  {/* Score badge */}
                  <div style={{
                    marginLeft:"auto", display:"flex", flexDirection:"column", alignItems:"center",
                    minWidth:40,
                  }}>
                    <span style={{
                      fontSize:16, fontWeight:700, fontFamily:"var(--font-mono)",
                      color: selectedDevice.score >= 70 ? "#22c55e" : selectedDevice.score >= 40 ? "#f59e0b" : "#ef4444",
                    }}>{selectedDevice.score}</span>
                    <span style={{ fontFamily:"var(--font-mono)", fontSize:7, color:"#444", letterSpacing:1 }}>SCORE</span>
                  </div>
                </div>

                {/* Meta row */}
                {[
                  selectedDevice.cc && `${selectedDevice.cc}${selectedDevice.org ? " · " + selectedDevice.org.slice(0, 24) : ""}`,
                  selectedDevice.dev?.os && selectedDevice.dev.os,
                ].filter(Boolean).map((line, i) => (
                  <div key={i} style={{ fontSize:10, color:"#444", fontFamily:"var(--font-mono)" }}>{line}</div>
                ))}
              </div>

              {/* Open ports */}
              {selectedDevice.open?.length > 0 && (
                <div style={{ padding:"10px 16px", borderBottom:"1px solid #111" }}>
                  <div style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#444", letterSpacing:1, marginBottom:8 }}>
                    OPEN PORTS · {selectedDevice.open.length}
                  </div>
                  <div style={{ display:"flex", flexDirection:"column", gap:4 }}>
                    {selectedDevice.open.slice(0, 10).map(p => (
                      <div key={p.port} style={{ display:"flex", alignItems:"center", gap:8 }}>
                        <span style={{
                          fontFamily:"var(--font-mono)", fontSize:10, fontWeight:600,
                          color: p.r === "critical" ? "#ef4444" : p.r === "high" ? "#f97316" : "#888",
                          minWidth:36,
                        }}>{p.port}</span>
                        <span style={{ fontSize:10, color:"#444", flex:1 }}>{p.n}</span>
                        <span style={{
                          fontFamily:"var(--font-mono)", fontSize:7, letterSpacing:.5,
                          padding:"1px 5px", borderRadius:3,
                          background: p.r === "critical" ? "rgba(239,68,68,.1)" : p.r === "high" ? "rgba(249,115,22,.1)" : "#111",
                          color: p.r === "critical" ? "#ef4444" : p.r === "high" ? "#f97316" : "#444",
                          border: `1px solid ${p.r === "critical" ? "rgba(239,68,68,.2)" : p.r === "high" ? "rgba(249,115,22,.2)" : "#222"}`,
                        }}>{p.r?.toUpperCase()}</span>
                      </div>
                    ))}
                    {selectedDevice.open.length > 10 && (
                      <div style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#333" }}>
                        +{selectedDevice.open.length - 10} more
                      </div>
                    )}
                  </div>
                </div>
              )}

              {/* Vulnerabilities */}
              {selectedDevice.vulns?.length > 0 ? (
                <div style={{ padding:"10px 16px" }}>
                  <div style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#444", letterSpacing:1, marginBottom:8 }}>
                    VULNERABILITIES · {selectedDevice.vulns.length}
                  </div>
                  <div style={{ display:"flex", flexDirection:"column", gap:6 }}>
                    {[...selectedDevice.vulns].sort(severityOrder).map(v => (
                      <div key={v.id} style={{
                        background:"#0a0a0a", border:"1px solid #1a1a1a",
                        borderRadius:6, padding:"10px 12px",
                        display:"flex", flexDirection:"column", gap:5,
                        borderLeft:`2px solid ${SEV_COLOR[v.sev] || "#444"}`,
                      }}>
                        <div style={{ display:"flex", alignItems:"center", gap:6 }}>
                          <span style={{ fontFamily:"var(--font-mono)", fontSize:10, fontWeight:700, color:"#fff" }}>{v.id}</span>
                          <span style={{
                            marginLeft:"auto", fontFamily:"var(--font-mono)", fontSize:7.5, fontWeight:700,
                            padding:"1px 5px", borderRadius:3, letterSpacing:.5,
                            background: SEV_BG[v.sev] || "#111",
                            color: SEV_COLOR[v.sev] || "#888",
                            border:`1px solid ${SEV_COLOR[v.sev] ? SEV_COLOR[v.sev] + "30" : "#222"}`,
                          }}>{v.sev}</span>
                          {v.s && (
                            <span style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#444" }}>{v.s.toFixed(1)}</span>
                          )}
                        </div>
                        {v.desc && (
                          <div style={{ fontSize:9.5, color:"#444", lineHeight:1.6 }}>
                            {v.desc.length > 90 ? v.desc.slice(0, 90) + "…" : v.desc}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              ) : selectedDevice.open?.length > 0 ? (
                <div style={{ padding:"16px", fontFamily:"var(--font-mono)", fontSize:9, color:"#333", textAlign:"center" }}>
                  NO CVEs FOUND
                </div>
              ) : null}
            </div>
          )}

          {/* Scanned targets list */}
          {devices.length > 0 && (
            <div style={{ borderTop:"1px solid #1a1a1a", padding:"10px 0", flexShrink:0 }}>
              <div style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#444", letterSpacing:1, padding:"0 16px 6px" }}>
                ALL TARGETS
              </div>
              {devices.map(d => (
                <div
                  key={d.ip}
                  onClick={() => setSelected(d.ip)}
                  style={{
                    display:"flex", alignItems:"center", gap:8,
                    padding:"6px 16px", cursor:"pointer",
                    background: selected === d.ip ? "#0a0a0a" : "transparent",
                    borderLeft: selected === d.ip ? "2px solid #fff" : "2px solid transparent",
                    transition:"all .1s",
                  }}
                  onMouseEnter={e => { if (selected !== d.ip) e.currentTarget.style.background = "#0a0a0a"; }}
                  onMouseLeave={e => { if (selected !== d.ip) e.currentTarget.style.background = "transparent"; }}
                >
                  <div style={{
                    width:5, height:5, borderRadius:"50%", flexShrink:0,
                    background: d.score >= 70 ? "#22c55e" : d.score >= 40 ? "#f59e0b" : "#ef4444",
                  }} />
                  <span style={{ fontFamily:"var(--font-mono)", fontSize:10, color: selected === d.ip ? "#fff" : "#888", flex:1 }}>{d.ip}</span>
                  <span style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#444" }}>{d.vulns?.length ?? 0}V</span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
