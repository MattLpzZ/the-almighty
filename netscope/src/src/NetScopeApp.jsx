import { useState, useCallback, useRef, useEffect, useMemo } from "react";
import GlobeMap from "./components/GlobeMap.jsx";
import AttackFeed from "./components/AttackFeed.jsx";
import Terminal from "./components/Terminal.jsx";
import ExportModal from "./components/ExportModal.jsx";
import { COUNTRIES, ATTACK_TYPES, PORTS } from "./data/datasets.js";
import { randIP, isValid, sc, rc, catColor } from "./utils/helpers.js";
import { genDevice } from "./utils/deviceGen.js";
import { exportNetScopeXLSX } from "./utils/excel.js";
import { scanIPReal, enrichVulnsNVD } from "./utils/osint.js";

export default function NetScopeApp({ onBack }) {
  const [query, setQuery] = useState("");
  const [devices, setDevices] = useState([]);
  const [scanning, setScanning] = useState(false);
  const [lines, setLines] = useState([`[*] NETSCOPE v2.1 — Network Intelligence Platform`, `[*] Sistema listo. Inicie un escaneo.`]);
  const [selected, setSelected] = useState(null);
  const [tab, setTab] = useState("map");
  const [attacks, setAttacks] = useState([]);
  const [autoScan, setAutoScan] = useState(false);
  const autoRef = useRef(null);
  const [showExport, setShowExport] = useState(false);
  const [filterRisk, setFilterRisk] = useState("all");
  const [filterCountry, setFilterCountry] = useState("all");
  const [searchQ, setSearchQ] = useState("");
  const [clock, setClock] = useState(new Date());
  const [sidePanel, setSidePanel] = useState("hosts");
  const [mapSize, setMapSize] = useState({ w: 780, h: 460 });
  const mapContainerRef = useRef(null);
  const [aiLoading, setAiLoading] = useState(false);
  const [aiResult, setAiResult]   = useState(null);
  const [aiTarget, setAiTarget]   = useState(null);
  const IA_URL = "http://localhost:7860";

  useEffect(() => { const t = setInterval(() => setClock(new Date()), 1000); return () => clearInterval(t); }, []);

  useEffect(() => {
    const el = mapContainerRef.current; if (!el) return;
    const { width: initW } = el.getBoundingClientRect();
    if (initW > 0) setMapSize({ w: Math.max(400, initW), h: Math.max(300, Math.min(520, initW * 0.55)) });
    const ro = new ResizeObserver(entries => {
      const { width } = entries[0].contentRect;
      setMapSize({ w: Math.max(400, width), h: Math.max(300, Math.min(520, width * 0.55)) });
    });
    ro.observe(el); return () => ro.disconnect();
  }, []);

  useEffect(() => {
    const t = setInterval(() => {
      const ckeys = Object.keys(COUNTRIES);
      const from = COUNTRIES[ckeys[Math.floor(Math.random() * ckeys.length)]];
      const to = COUNTRIES[ckeys[Math.floor(Math.random() * ckeys.length)]];
      const type = ATTACK_TYPES[Math.floor(Math.random() * ATTACK_TYPES.length)];
      const now = new Date();
      setAttacks(prev => [...prev.slice(-60), {
        fromIP: randIP(), toIP: randIP(),
        fromLat: from.lat + (Math.random() - 0.5) * 6, fromLng: from.lng + (Math.random() - 0.5) * 8,
        toLat: to.lat + (Math.random() - 0.5) * 6, toLng: to.lng + (Math.random() - 0.5) * 8,
        type, time: now.toLocaleTimeString(), ts: Date.now(),
      }]);
    }, 1200);
    return () => clearInterval(t);
  }, []);

  const addDevice = useCallback(ip => {
    const d = genDevice(ip);
    setDevices(prev => { if (prev.find(x => x.ip === ip)) return prev; return [d, ...prev].slice(0, 500); });
    return d;
  }, []);

  const isPrivateIP = ip => /^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|127\.)/.test(ip);

  const runScan = useCallback(async (ip) => {
    if (scanning) return;
    const target = ip || query.trim();
    if (!target) return;
    if (!isValid(target)) { setLines(p => [...p.slice(-80), `[!] "${target}" no es una IP válida`]); return; }
    setScanning(true);

    if (isPrivateIP(target)) {
      setLines(p => [...p.slice(-80), `$ netscope scan --target ${target} --mode simulation`, `[*] IP privada — sin datos OSINT, modo simulado`]);
      const d = addDevice(target);
      d.open.forEach((p, idx) => { setTimeout(() => setLines(prev => [...prev.slice(-80), `[+] ${p.port}/${p.n} — ${p.banner}`]), idx * 60); });
      setTimeout(() => { setLines(p => [...p.slice(-80), `[SIM] ✓ ${target}: ${d.open.length} puertos | ${d.vulns.length} CVEs | Score ${d.score}/100`]); setScanning(false); setSelected(target); }, d.open.length * 60 + 400);
      return;
    }

    setLines(p => [...p.slice(-80),
      `$ netscope scan --target ${target} --real-osint`,
      `[*] Consultando Shodan InternetDB...`,
      `[*] Consultando ipinfo.io...`,
      `[*] Consultando AlienVault OTX...`,
    ]);

    try {
      const d = await scanIPReal(target);
      setDevices(prev => prev.find(x => x.ip === target) ? prev : [d, ...prev].slice(0, 500));
      setLines(p => [
        ...p.slice(-80),
        `[+] ${target} — ${d.org}`,
        `[+] ${d.city ? d.city + ", " : ""}${d.country} (${d.cc}) | ASN: ${d.asn || "N/A"}`,
        ...(d.hostnames.length ? [`[+] Hostnames: ${d.hostnames.slice(0, 3).join(", ")}`] : []),
        ...(d.tags.length ? [`[+] Tags Shodan: ${d.tags.join(", ")}`] : []),
        ...d.open.map(p => `[+] ${p.port}/${p.n} — ${p.banner}`),
        ...(d.vulns.length ? [`[VULN] ${d.vulns.length} CVE(s): ${d.vulns.map(v => v.id).slice(0, 3).join(", ")}${d.vulns.length > 3 ? "..." : ""}`] : [`[OK] Sin CVEs conocidos en Shodan`]),
        ...(d.threatPulses > 0 ? [`[!] OTX: ${d.threatPulses} pulsos de amenaza activos`] : []),
        ...(d.honeypot ? [`[HONEY] ⚠ Etiquetado como Honeypot en Shodan`] : []),
        `[*] ✓ Score: ${d.score}/100 | ${d.open.length} puertos reales | Datos live`,
      ]);
      setSelected(target);
      if (d.vulns.length > 0) {
        setLines(p => [...p.slice(-80), `[*] Enriqueciendo CVEs con NVD...`]);
        enrichVulnsNVD(d.vulns).then(enriched => {
          setDevices(prev => prev.map(x => x.ip === target ? { ...x, vulns: enriched } : x));
          setLines(p => [...p.slice(-80), `[NVD] CVEs actualizados con CVSS real`]);
        });
      }
    } catch (e) {
      setLines(p => [...p.slice(-80), `[!] ${e.message}`, `[*] Fallback a datos simulados`]);
      const d = addDevice(target);
      setDevices(prev => prev.find(x => x.ip === target) ? prev : [d, ...prev].slice(0, 500));
      setSelected(target);
    }
    setScanning(false);
  }, [query, scanning, addDevice]);

  const askAI = useCallback(async (dev) => {
    if (aiLoading) return;
    setAiTarget(dev.ip);
    setAiLoading(true);
    setAiResult("Conectando con IA Privada...");

    const payload = {
      ip: dev.ip,
      org: dev.org || "",
      country: `${dev.cc} ${dev.country}`,
      city: dev.city || "",
      device_type: `${dev.dev?.icon || ""} ${dev.dev?.type || ""}`,
      os: dev.dev?.os || "",
      score: dev.score,
      hostnames: dev.hostnames || [],
      tags: dev.tags || [],
      open_ports: (dev.open || []).map(p => ({ port: p.port, service: p.n, banner: p.banner || "", risk: p.r || "medium" })),
      vulns: (dev.vulns || []).map(v => ({ id: v.id, name: v.name || "", cvss: v.s || 0, severity: v.sev || "", description: v.desc || "" })),
      honeypot: dev.honeypot || false,
      is_real: dev.isReal || false,
    };

    try {
      const res = await fetch(`${IA_URL}/api/pentest-target`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const reader = res.body.getReader(), dec = new TextDecoder();
      let buf = "", raw = "";
      setAiResult("");
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        const parts = buf.split("\n\n"); buf = parts.pop();
        for (const part of parts) {
          const line = part.trim();
          if (!line.startsWith("data: ")) continue;
          try {
            const ev = JSON.parse(line.slice(6));
            if (ev.type === "token") { raw += ev.t; setAiResult(raw); }
          } catch {}
        }
      }
    } catch (err) {
      setAiResult(`Error conectando con IA Privada (localhost:7860)\n\nAsegúrate que el contenedor esté corriendo:\n  .\\ia.ps1 chat\n\nError: ${err.message}`);
    }
    setAiLoading(false);
  }, [aiLoading, IA_URL]);

  const scanBatch = useCallback(n => {
    if (scanning) return;
    setScanning(true);
    setLines(p => [...p.slice(-60), `$ netscope batch --random --count ${n} --parallel`, `[*] Iniciando escaneo masivo de ${n} hosts...`]);
    let done = 0;
    for (let i = 0; i < n; i++) {
      setTimeout(() => {
        const ip = randIP(); const d = addDevice(ip);
        setLines(p => [...p.slice(-80), `[+] ${ip} ${d.dev.icon} ${d.dev.type} | ${d.country} | ${d.org} | Score:${d.score}${d.vulns.length ? ` | ⚠${d.vulns.length} CVEs` : ""}`]);
        done++; if (done >= n) { setLines(p => [...p.slice(-80), `[*] ✓ Batch completado: ${n} hosts escaneados`]); setScanning(false); }
      }, i * 180);
    }
  }, [scanning, addDevice]);

  useEffect(() => {
    if (autoScan) {
      autoRef.current = setInterval(() => {
        const ip = randIP(); const d = addDevice(ip);
        setLines(p => [...p.slice(-60), `[+] AUTO ${ip} ${d.dev.icon} ${d.country} Score:${d.score}`]);
      }, 1000);
    } else clearInterval(autoRef.current);
    return () => clearInterval(autoRef.current);
  }, [autoScan, addDevice]);

  const filtered = useMemo(() => {
    let f = devices;
    if (filterRisk === "critical") f = f.filter(d => d.score < 40);
    else if (filterRisk === "medium") f = f.filter(d => d.score >= 40 && d.score < 70);
    else if (filterRisk === "safe") f = f.filter(d => d.score >= 70);
    if (filterCountry !== "all") f = f.filter(d => d.cc === filterCountry);
    if (searchQ) f = f.filter(d => d.ip.includes(searchQ) || d.dev.type.toLowerCase().includes(searchQ.toLowerCase()) || d.org.toLowerCase().includes(searchQ.toLowerCase()));
    return f;
  }, [devices, filterRisk, filterCountry, searchQ]);

  const selDev = selected ? devices.find(d => d.ip === selected) : null;
  const stats = useMemo(() => {
    const cc = new Set(devices.map(d => d.cc));
    return {
      hosts: devices.length, ports: devices.reduce((a, d) => a + d.open.length, 0),
      vulns: devices.reduce((a, d) => a + d.vulns.length, 0), countries: cc.size,
      critHosts: devices.filter(d => d.score < 40).length,
      honeypots: devices.filter(d => d.honeypot).length,
      avgScore: devices.length ? Math.round(devices.reduce((a, d) => a + d.score, 0) / devices.length) : 0,
    };
  }, [devices]);
  const countryCounts = useMemo(() => { const m = {}; devices.forEach(d => { m[d.cc] = (m[d.cc] || 0) + 1; }); return Object.entries(m).sort((a, b) => b[1] - a[1]); }, [devices]);
  const portCounts = useMemo(() => { const m = {}; devices.forEach(d => d.open.forEach(p => { m[p.port] = (m[p.port] || 0) + 1; })); return Object.entries(m).sort((a, b) => b[1] - a[1]); }, [devices]);
  const catCounts = useMemo(() => { const m = {}; devices.forEach(d => d.open.forEach(p => { const c = p.cat || "other"; m[c] = (m[c] || 0) + 1; })); return Object.entries(m).sort((a, b) => b[1] - a[1]); }, [devices]);

  const TABS = [
    { id: "map", l: "Mapa Global" }, { id: "vulns", l: "CVEs" },
    { id: "ports", l: "Puertos" }, { id: "terminal", l: "Terminal" },
  ];

  return (
    <div style={{ background: "#060810", minHeight: "100vh", color: "#c8ccd4", fontFamily: "'IBM Plex Mono','JetBrains Mono','Fira Code',monospace" }}>
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@300;400;500;600;700&family=Orbitron:wght@400;500;600;700;800;900&display=swap');
        @keyframes blink{50%{opacity:0}}
        @keyframes fadeIn{from{opacity:0;transform:translateY(4px)}to{opacity:1;transform:translateY(0)}}
        @keyframes scanH{from{transform:translateX(-100%)}to{transform:translateX(200%)}}
        *{box-sizing:border-box;margin:0;padding:0}
        ::-webkit-scrollbar{width:3px}::-webkit-scrollbar-track{background:#060810}::-webkit-scrollbar-thumb{background:#1a2235;border-radius:2px}
        input:focus,button:focus{outline:none}
        button{transition:all .12s ease}button:hover{filter:brightness(1.15)}
        a:hover{opacity:.8}
        select{appearance:none;background-image:url("data:image/svg+xml;charset=UTF-8,%3csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%234a5568' stroke-width='2'%3e%3cpolyline points='6 9 12 15 18 9'%3e%3c/polyline%3e%3c/svg%3e");background-repeat:no-repeat;background-position:right 6px center;background-size:12px;padding-right:22px!important}
      `}</style>

      {showExport && <ExportModal devices={filtered} onClose={() => setShowExport(false)} />}

      {/* TOP BAR */}
      <header style={{ background: "linear-gradient(180deg,#0a0e18,#080c14)", borderBottom: "1px solid #12182a", padding: "6px 16px", display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 8, position: "sticky", top: 0, zIndex: 50 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          {onBack && (
            <button onClick={onBack} style={{ background: "transparent", border: "1px solid #1a2540", borderRadius: 6, padding: "4px 10px", color: "#4a5568", fontSize: 9, fontFamily: "inherit", cursor: "pointer", fontWeight: 600, letterSpacing: 1 }}>
              ← HUB
            </button>
          )}
          <div style={{ width: 28, height: 28, borderRadius: 6, background: "linear-gradient(135deg,#32d74b22,#0a84ff22)", border: "1px solid #32d74b33", display: "flex", alignItems: "center", justifyContent: "center", fontSize: 14 }}>⬡</div>
          <h1 style={{ fontFamily: "'Orbitron'", fontSize: 16, fontWeight: 900, color: "#e5e5e7", letterSpacing: 3, margin: 0 }}>
            NET<span style={{ color: "#32d74b" }}>SCOPE</span>
          </h1>
          <span style={{ fontSize: 7, color: "#32d74b", background: "#32d74b15", padding: "2px 6px", borderRadius: 3, letterSpacing: 1, fontWeight: 600 }}>v2.1</span>
        </div>

        <div style={{ display: "flex", gap: 6, flex: "1 1 300px", maxWidth: 500 }}>
            <div style={{ flex: 1, position: "relative" }}>
              <span style={{ position: "absolute", left: 10, top: "50%", transform: "translateY(-50%)", color: "#32d74b", fontSize: 10 }}>⌘</span>
              <input value={query} onChange={e => setQuery(e.target.value)} onKeyDown={e => e.key === "Enter" && runScan()}
                placeholder="IP address (ej. 192.168.1.1)"
                style={{ width: "100%", background: "#0c1020", border: "1px solid #1a2540", borderRadius: 8, padding: "7px 10px 7px 28px", color: "#e5e5e7", fontSize: 11, fontFamily: "inherit" }} />
            </div>
            <button onClick={() => runScan()} disabled={scanning}
              style={{ background: scanning ? "#1a2540" : "linear-gradient(135deg,#32d74b,#28a745)", border: "none", borderRadius: 8, padding: "0 14px", color: scanning ? "#4a5568" : "#04060c", fontWeight: 800, fontSize: 10, fontFamily: "inherit", cursor: scanning ? "wait" : "pointer", letterSpacing: 1 }}>
              {scanning ? "◌" : "⚡"} SCAN
            </button>
          </div>

        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <span style={{ fontSize: 10, color: "#4a5568", fontVariantNumeric: "tabular-nums" }}>{clock.toLocaleTimeString()}</span>
          <button onClick={() => setAutoScan(!autoScan)}
            style={{ display: "flex", alignItems: "center", gap: 4, padding: "4px 10px", background: autoScan ? "#32d74b12" : "transparent", border: `1px solid ${autoScan ? "#32d74b44" : "#1a2540"}`, borderRadius: 6, color: autoScan ? "#32d74b" : "#4a5568", fontSize: 9, fontFamily: "inherit", cursor: "pointer", fontWeight: 600 }}>
            <span style={{ width: 6, height: 6, borderRadius: "50%", background: autoScan ? "#32d74b" : "#4a5568", animation: autoScan ? "blink 1.2s infinite" : "none" }} />
            {autoScan ? "LIVE" : "OFFLINE"}
          </button>
          <button onClick={() => exportNetScopeXLSX(filtered)} disabled={!devices.length}
            style={{ padding: "4px 10px", background: "transparent", border: "1px solid #1a2540", borderRadius: 6, color: "#8e8e93", fontSize: 9, fontFamily: "inherit", cursor: "pointer" }}>
            ↓ XLSX
          </button>
          <button onClick={() => setShowExport(true)} disabled={!devices.length}
            style={{ padding: "4px 10px", background: "transparent", border: "1px solid #1a2540", borderRadius: 6, color: "#8e8e93", fontSize: 9, fontFamily: "inherit", cursor: "pointer" }}>
            ↓ Export
          </button>
        </div>
      </header>

      <div style={{ display: "flex", height: "calc(100vh - 42px)" }}>
        {/* LEFT SIDEBAR */}
        <aside style={{ width: 280, background: "#080c14", borderRight: "1px solid #12182a", display: "flex", flexDirection: "column", flexShrink: 0 }}>
            <div style={{ padding: "8px 10px", borderBottom: "1px solid #0e1424", display: "flex", gap: 4 }}>
              {[["Batch 25", 25, "#0a84ff"], ["Batch 50", 50, "#bf5af2"], ["Mass 100", 100, "#ff2d55"]].map(([l, n, c]) => (
                <button key={n} onClick={() => scanBatch(n)} disabled={scanning}
                  style={{ flex: 1, padding: "6px 0", background: `${c}12`, border: `1px solid ${c}33`, borderRadius: 6, color: c, fontSize: 9, fontFamily: "inherit", cursor: "pointer", fontWeight: 600 }}>
                  {l}
                </button>
              ))}
            </div>

            <div style={{ padding: 8, borderBottom: "1px solid #0e1424", display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 4 }}>
              {[
                { l: "HOSTS", v: stats.hosts, c: "#32d74b" }, { l: "VULNS", v: stats.vulns, c: "#ff2d55" }, { l: "PAÍSES", v: stats.countries, c: "#0a84ff" },
                { l: "PUERTOS", v: stats.ports, c: "#bf5af2" }, { l: "CRÍTICOS", v: stats.critHosts, c: "#ff6b35" }, { l: "AVG", v: stats.avgScore, c: sc(stats.avgScore) },
              ].map(s => (
                <div key={s.l} style={{ background: "#060810", borderRadius: 5, padding: "4px 6px", textAlign: "center" }}>
                  <div style={{ fontSize: 14, fontWeight: 800, color: s.c, fontFamily: "'Orbitron'" }}>{s.v}</div>
                  <div style={{ fontSize: 6, color: "#3a4555", letterSpacing: 1 }}>{s.l}</div>
                </div>
              ))}
            </div>

            <div style={{ display: "flex", borderBottom: "1px solid #0e1424" }}>
              {[{ id: "hosts", l: "Hosts" }, { id: "attacks", l: "Ataques" }, { id: "stats", l: "Stats" }].map(t => (
                <button key={t.id} onClick={() => setSidePanel(t.id)}
                  style={{ flex: 1, padding: "6px 0", background: "transparent", border: "none", borderBottom: sidePanel === t.id ? "2px solid #32d74b" : "2px solid transparent", color: sidePanel === t.id ? "#e5e5e7" : "#4a5568", fontSize: 9, fontFamily: "inherit", cursor: "pointer", fontWeight: 600 }}>
                  {t.l}
                </button>
              ))}
            </div>

            {sidePanel === "hosts" && (
              <div style={{ padding: "6px 10px", borderBottom: "1px solid #0e1424" }}>
                <input value={searchQ} onChange={e => setSearchQ(e.target.value)} placeholder="Buscar IP, tipo, org..."
                  style={{ width: "100%", background: "#060810", border: "1px solid #12182a", borderRadius: 5, padding: "5px 8px", color: "#c8ccd4", fontSize: 9, fontFamily: "inherit", marginBottom: 4 }} />
                <div style={{ display: "flex", gap: 3 }}>
                  {[{ v: "all", l: "All", c: "#8e8e93" }, { v: "critical", l: "Crit", c: "#ff2d55" }, { v: "medium", l: "Med", c: "#ffd60a" }, { v: "safe", l: "Safe", c: "#32d74b" }].map(f => (
                    <button key={f.v} onClick={() => setFilterRisk(f.v)}
                      style={{ flex: 1, padding: "3px 0", background: filterRisk === f.v ? `${f.c}15` : "transparent", border: `1px solid ${filterRisk === f.v ? f.c + "44" : "#12182a"}`, borderRadius: 4, color: filterRisk === f.v ? f.c : "#3a4555", fontSize: 8, fontFamily: "inherit", cursor: "pointer" }}>{f.l}</button>
                  ))}
                </div>
                {countryCounts.length > 1 && (
                  <select value={filterCountry} onChange={e => setFilterCountry(e.target.value)}
                    style={{ width: "100%", background: "#060810", border: "1px solid #12182a", borderRadius: 5, padding: "4px 6px", color: "#c8ccd4", fontSize: 9, fontFamily: "inherit", marginTop: 4 }}>
                    <option value="all">Todos ({stats.countries} países)</option>
                    {countryCounts.map(([cc, n]) => <option key={cc} value={cc}>{COUNTRIES[cc]?.n || cc} ({n})</option>)}
                  </select>
                )}
              </div>
            )}

            <div style={{ flex: 1, overflowY: "auto" }}>
              {sidePanel === "hosts" && (
                <>
                  {filtered.length === 0 && <div style={{ padding: 20, textAlign: "center", color: "#2a3345", fontSize: 10 }}>Inicie un escaneo</div>}
                  {filtered.map(d => (
                    <div key={d.ip} onClick={() => setSelected(d.ip === selected ? null : d.ip)}
                      style={{ padding: "7px 10px", borderBottom: "1px solid #0a0e18", cursor: "pointer", background: d.ip === selected ? "#0e1424" : "transparent", transition: "background .08s" }}
                      onMouseEnter={e => { if (d.ip !== selected) e.currentTarget.style.background = "#0b0f1a"; }}
                      onMouseLeave={e => { if (d.ip !== selected) e.currentTarget.style.background = "transparent"; }}>
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                        <div style={{ display: "flex", alignItems: "center", gap: 4 }}>
                          <span style={{ width: 5, height: 5, borderRadius: "50%", background: sc(d.score), flexShrink: 0 }} />
                          <span style={{ fontSize: 10, color: "#32d74b", fontWeight: 600 }}>{d.ip}</span>
                          {d.isReal && <span style={{ fontSize: 6, color: "#0a84ff", background: "#0a84ff12", padding: "0 3px", borderRadius: 2, fontWeight: 700, letterSpacing: 0.5 }}>LIVE</span>}
                          {!d.isReal && <span style={{ fontSize: 6, color: "#4a5568", background: "#4a556812", padding: "0 3px", borderRadius: 2 }}>SIM</span>}
                          {d.honeypot && <span style={{ fontSize: 7, color: "#ffd60a", background: "#ffd60a12", padding: "0 3px", borderRadius: 2 }}>🍯</span>}
                        </div>
                        <span style={{ fontSize: 12, fontWeight: 800, color: sc(d.score), fontFamily: "'Orbitron'" }}>{d.score}</span>
                      </div>
                      <div style={{ fontSize: 8, color: "#3a4555", marginTop: 2 }}>{d.dev.icon} {d.dev.type} • {d.cc} • {d.org}</div>
                      <div style={{ display: "flex", gap: 2, marginTop: 3, flexWrap: "wrap" }}>
                        {d.open.slice(0, 6).map(p => (
                          <span key={p.port} style={{ fontSize: 7, padding: "0px 3px", borderRadius: 2, background: `${rc(p.r)}10`, color: rc(p.r), border: `1px solid ${rc(p.r)}20` }}>{p.port}</span>
                        ))}
                        {d.open.length > 6 && <span style={{ fontSize: 7, color: "#3a4555" }}>+{d.open.length - 6}</span>}
                      </div>
                    </div>
                  ))}
                </>
              )}

              {sidePanel === "attacks" && <AttackFeed attacks={attacks} />}

              {sidePanel === "stats" && (
                <div style={{ padding: 10 }}>
                  <div style={{ fontSize: 8, color: "#4a5568", letterSpacing: 2, marginBottom: 6 }}>PUERTOS MÁS COMUNES</div>
                  {portCounts.slice(0, 10).map(([port, n]) => {
                    const max = portCounts[0]?.[1] || 1;
                    const info = {};
                    return (
                      <div key={port} style={{ display: "flex", alignItems: "center", gap: 6, marginBottom: 4 }}>
                        <span style={{ fontSize: 8, color: "#0a84ff", width: 36, textAlign: "right", fontWeight: 600 }}>{port}</span>
                        <div style={{ flex: 1, height: 6, background: "#0e1424", borderRadius: 3, overflow: "hidden" }}>
                          <div style={{ width: `${(n / max) * 100}%`, height: "100%", background: "#0a84ff", borderRadius: 3, transition: "width .3s" }} />
                        </div>
                        <span style={{ fontSize: 8, color: "#4a5568", width: 24 }}>{n}</span>
                      </div>
                    );
                  })}

                  <div style={{ fontSize: 8, color: "#4a5568", letterSpacing: 2, margin: "12px 0 6px" }}>TOP PAÍSES</div>
                  {countryCounts.slice(0, 8).map(([cc, n]) => (
                    <div key={cc} style={{ display: "flex", alignItems: "center", gap: 6, marginBottom: 3, cursor: "pointer" }}
                      onClick={() => setFilterCountry(filterCountry === cc ? "all" : cc)}>
                      <span style={{ fontSize: 9, width: 24, fontWeight: 600, color: filterCountry === cc ? "#32d74b" : "#8e8e93" }}>{cc}</span>
                      <div style={{ flex: 1, height: 5, background: "#0e1424", borderRadius: 3, overflow: "hidden" }}>
                        <div style={{ width: `${(n / (countryCounts[0]?.[1] || 1)) * 100}%`, height: "100%", background: filterCountry === cc ? "#32d74b" : "#0a84ff", borderRadius: 3 }} />
                      </div>
                      <span style={{ fontSize: 8, color: "#4a5568", width: 20 }}>{n}</span>
                    </div>
                  ))}

                  {stats.honeypots > 0 && (
                    <div style={{ marginTop: 12, background: "#ffd60a08", border: "1px solid #ffd60a22", borderRadius: 6, padding: 8 }}>
                      <div style={{ fontSize: 8, color: "#ffd60a", fontWeight: 600 }}>🍯 HONEYPOTS: {stats.honeypots}</div>
                      <div style={{ fontSize: 8, color: "#4a5568", marginTop: 2 }}>Dispositivos con patrones sospechosos</div>
                    </div>
                  )}
                </div>
              )}
            </div>
          </aside>

        {/* MAIN CONTENT */}
        <main style={{ flex: 1, display: "flex", flexDirection: "column", overflow: "hidden" }}>
          <div style={{ display: "flex", gap: 0, borderBottom: "1px solid #12182a", background: "#080c14", flexShrink: 0 }}>
            {TABS.map(t => (
              <button key={t.id} onClick={() => setTab(t.id)}
                style={{ padding: "7px 14px", background: "transparent", border: "none", borderBottom: tab === t.id ? "2px solid #32d74b" : "2px solid transparent", color: tab === t.id ? "#e5e5e7" : "#4a5568", fontSize: 10, fontFamily: "inherit", cursor: "pointer", fontWeight: tab === t.id ? 700 : 400, letterSpacing: 0.5 }}>
                {t.l}
              </button>
            ))}
          </div>

          <div style={{ flex: 1, overflow: "auto", padding: 12 }}>
            {/* MAP */}
            {tab === "map" && (
              <div ref={mapContainerRef} style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                <GlobeMap devices={filtered} onSelect={ip => setSelected(ip === selected ? null : ip)} selected={selected} attacks={attacks} width={mapSize.w} height={mapSize.h} />
                {countryCounts.length > 0 && (
                  <div style={{ display: "flex", gap: 3, flexWrap: "wrap" }}>
                    {countryCounts.slice(0, 20).map(([cc, n]) => (
                      <button key={cc} onClick={() => setFilterCountry(filterCountry === cc ? "all" : cc)}
                        style={{ background: filterCountry === cc ? "#32d74b15" : "#0a0e18", border: `1px solid ${filterCountry === cc ? "#32d74b44" : "#12182a"}`, borderRadius: 5, padding: "3px 8px", display: "flex", alignItems: "center", gap: 4, cursor: "pointer", fontFamily: "inherit" }}>
                        <span style={{ fontSize: 9, fontWeight: 600, color: filterCountry === cc ? "#32d74b" : "#8e8e93" }}>{cc}</span>
                        <span style={{ fontSize: 8, color: "#4a5568" }}>{n}</span>
                      </button>
                    ))}
                  </div>
                )}
              </div>
            )}

            {/* VULNS */}
            {tab === "vulns" && (
              <div>
                <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit,minmax(160px,1fr))", gap: 8, marginBottom: 12 }}>
                  {[
                    { l: "TOTAL CVEs", v: devices.reduce((a, d) => a + d.vulns.length, 0), c: "#ff2d55" },
                    { l: "HOSTS AFECTADOS", v: devices.filter(d => d.vulns.length > 0).length, c: "#ff6b35" },
                    { l: "CRÍTICOS", v: devices.reduce((a, d) => a + d.vulns.filter(v => v.sev === "CRITICAL").length, 0), c: "#ff2d55" },
                    { l: "HONEYPOTS", v: stats.honeypots, c: "#ffd60a" },
                  ].map(s => (
                    <div key={s.l} style={{ background: "#0a0e18", border: "1px solid #12182a", borderRadius: 8, padding: "10px 12px" }}>
                      <div style={{ fontSize: 7, color: "#4a5568", letterSpacing: 1 }}>{s.l}</div>
                      <div style={{ fontSize: 22, fontWeight: 800, color: s.c, fontFamily: "'Orbitron'", marginTop: 2 }}>{s.v}</div>
                    </div>
                  ))}
                </div>
                <div style={{ background: "#0a0e18", border: "1px solid #12182a", borderRadius: 8, overflow: "hidden" }}>
                  <div style={{ padding: "8px 12px", borderBottom: "1px solid #12182a" }}>
                    <span style={{ fontSize: 8, color: "#4a5568", letterSpacing: 2, fontWeight: 600 }}>VULNERABILIDADES DETECTADAS</span>
                  </div>
                  <div style={{ maxHeight: 500, overflowY: "auto" }}>
                    {devices.flatMap(d => d.vulns.map(v => ({ ...v, ip: d.ip }))).sort((a, b) => b.s - a.s).slice(0, 40).map((v, i) => (
                      <div key={`${v.id}-${v.ip}-${i}`} style={{ display: "flex", gap: 8, alignItems: "center", padding: "8px 12px", borderBottom: "1px solid #0c1020", cursor: "pointer" }}
                        onClick={() => { setSelected(v.ip); setTab("map"); }}>
                        <div style={{ width: 36, height: 36, borderRadius: 8, background: `${rc(v.sev)}10`, border: `1px solid ${rc(v.sev)}22`, display: "flex", alignItems: "center", justifyContent: "center", flexShrink: 0 }}>
                          <span style={{ fontSize: 13, fontWeight: 900, color: rc(v.sev), fontFamily: "'Orbitron'" }}>{v.s}</span>
                        </div>
                        <div style={{ flex: 1, minWidth: 0 }}>
                          <div style={{ fontSize: 10, color: "#e5e5e7", fontWeight: 600 }}>{v.name}</div>
                          <div style={{ fontSize: 9, color: "#8e8e93", marginTop: 1 }}>{v.desc}</div>
                          <div style={{ fontSize: 8, color: "#4a5568", marginTop: 2 }}>{v.id} • {v.ip}</div>
                        </div>
                        <span style={{ fontSize: 7, padding: "2px 6px", borderRadius: 4, background: `${rc(v.sev)}12`, color: rc(v.sev), fontWeight: 700, letterSpacing: 1, whiteSpace: "nowrap" }}>{v.sev}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            )}

            {/* PORTS */}
            {tab === "ports" && (
              <div>
                <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginBottom: 12 }}>
                  {catCounts.map(([cat, n]) => (
                    <div key={cat} style={{ background: "#0a0e18", border: `1px solid ${catColor(cat)}22`, borderRadius: 8, padding: "8px 14px", textAlign: "center" }}>
                      <div style={{ fontSize: 18, fontWeight: 800, color: catColor(cat), fontFamily: "'Orbitron'" }}>{n}</div>
                      <div style={{ fontSize: 8, color: catColor(cat), textTransform: "uppercase", letterSpacing: 1, marginTop: 2 }}>{cat}</div>
                    </div>
                  ))}
                </div>
                <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill,minmax(180px,1fr))", gap: 6 }}>
                  {portCounts.map(([port, n]) => {
                    const info = PORTS[port];
                    if (!info) return null;
                    return (
                      <div key={port} style={{ background: "#0a0e18", border: "1px solid #12182a", borderRadius: 8, padding: "10px 12px", borderLeft: `3px solid ${catColor(info.cat)}` }}>
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                          <span style={{ fontSize: 13, fontWeight: 800, color: rc(info.r) }}>{port}</span>
                          <div style={{ display: "flex", gap: 4 }}>
                            <span style={{ fontSize: 7, padding: "1px 5px", borderRadius: 3, background: `${catColor(info.cat)}15`, color: catColor(info.cat), letterSpacing: 1, textTransform: "uppercase" }}>{info.cat}</span>
                            <span style={{ fontSize: 7, padding: "1px 5px", borderRadius: 3, background: `${rc(info.r)}12`, color: rc(info.r), fontWeight: 600 }}>{info.r}</span>
                          </div>
                        </div>
                        <div style={{ fontSize: 11, color: "#e5e5e7", fontWeight: 600, marginTop: 3 }}>{info.n}</div>
                        <div style={{ fontSize: 9, color: "#4a5568", marginTop: 2 }}>{n} hosts expuestos</div>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            {/* TERMINAL */}
            {tab === "terminal" && <div style={{ height: "100%" }}><Terminal lines={lines} scanning={scanning} /></div>}
          </div>
        </main>

        {/* DETAIL PANEL */}
        {selDev && (
          <aside style={{ width: 310, background: "#080c14", borderLeft: "1px solid #12182a", overflowY: "auto", flexShrink: 0, animation: "fadeIn .15s ease" }}>
            <div style={{ padding: "12px 14px", borderBottom: "1px solid #12182a", position: "relative" }}>
              <button onClick={() => setSelected(null)} style={{ position: "absolute", right: 10, top: 10, background: "transparent", border: "none", color: "#4a5568", fontSize: 14, cursor: "pointer", lineHeight: 1 }}>✕</button>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", paddingRight: 24 }}>
                <div>
                  <div style={{ fontSize: 7, color: "#3a4555", letterSpacing: 2 }}>HOST INTELLIGENCE</div>
                  <div style={{ fontSize: 15, fontWeight: 800, color: "#32d74b", fontFamily: "'Orbitron'", marginTop: 2 }}>{selDev.ip}</div>
                  {selDev.honeypot && <span style={{ fontSize: 8, color: "#ffd60a", background: "#ffd60a12", padding: "1px 6px", borderRadius: 3, marginTop: 3, display: "inline-block" }}>🍯 Posible Honeypot</span>}
                </div>
                <div style={{ width: 50, height: 50, borderRadius: "50%", border: `3px solid ${sc(selDev.score)}`, display: "flex", alignItems: "center", justifyContent: "center", boxShadow: `0 0 20px ${sc(selDev.score)}18` }}>
                  <span style={{ fontSize: 15, fontWeight: 900, color: sc(selDev.score), fontFamily: "'Orbitron'" }}>{selDev.score}</span>
                </div>
              </div>
            </div>

            {selDev.isReal && (
              <div style={{ margin: "8px 14px 4px", padding: "4px 8px", background: "#0a84ff0a", border: "1px solid #0a84ff22", borderRadius: 5, display: "flex", alignItems: "center", justifyContent: "space-between" }}>
                <span style={{ fontSize: 8, color: "#0a84ff", fontWeight: 700, letterSpacing: 1 }}>OSINT LIVE</span>
                <span style={{ fontSize: 7, color: "#4a5568" }}>Shodan · ipinfo · OTX</span>
              </div>
            )}

            <div style={{ padding: "8px 14px", display: "grid", gridTemplateColumns: "1fr 1fr", gap: 4 }}>
              {[
                { l: "TIPO", v: `${selDev.dev.icon} ${selDev.dev.type}` }, { l: "OS/FW", v: selDev.dev.os },
                { l: "PAÍS", v: `${selDev.cc} ${selDev.country}` }, { l: "CIUDAD", v: selDev.city || "—" },
                { l: "ORG", v: selDev.org }, { l: "ASN", v: selDev.asn ? selDev.asn.replace(/^AS\d+\s*/, "") : "—" },
                { l: "UPTIME", v: selDev.uptime }, { l: "ÚLTIMO", v: selDev.lastSeen.toLocaleDateString() },
              ].map(f => (
                <div key={f.l} style={{ background: "#060810", borderRadius: 5, padding: "5px 7px" }}>
                  <div style={{ fontSize: 6, color: "#3a4555", letterSpacing: 1 }}>{f.l}</div>
                  <div style={{ fontSize: 9, color: "#c8ccd4", marginTop: 1, wordBreak: "break-word" }}>{f.v}</div>
                </div>
              ))}
            </div>

            {selDev.isReal && selDev.threatPulses > 0 && (
              <div style={{ margin: "0 14px 4px", padding: "6px 8px", background: "#ff2d5508", border: "1px solid #ff2d5520", borderRadius: 5, display: "flex", alignItems: "center", justifyContent: "space-between" }}>
                <span style={{ fontSize: 8, color: "#ff6b35" }}>AlienVault OTX</span>
                <span style={{ fontSize: 10, fontWeight: 800, color: "#ff2d55", fontFamily: "'Orbitron'" }}>{selDev.threatPulses} <span style={{ fontSize: 7, fontWeight: 400 }}>pulsos</span></span>
              </div>
            )}

            {selDev.tags && selDev.tags.length > 0 && (
              <div style={{ padding: "0 14px 6px" }}>
                <div style={{ fontSize: 6, color: "#3a4555", letterSpacing: 1, marginBottom: 4 }}>SHODAN TAGS</div>
                <div style={{ display: "flex", gap: 3, flexWrap: "wrap" }}>
                  {selDev.tags.map(t => (
                    <span key={t} style={{ fontSize: 7, padding: "1px 5px", borderRadius: 3, background: "#ffd60a10", color: "#ffd60a", border: "1px solid #ffd60a20" }}>{t}</span>
                  ))}
                </div>
              </div>
            )}

            {selDev.hostnames && selDev.hostnames.length > 0 && (
              <div style={{ padding: "0 14px 6px" }}>
                <div style={{ fontSize: 6, color: "#3a4555", letterSpacing: 1, marginBottom: 4 }}>HOSTNAMES ({selDev.hostnames.length})</div>
                {selDev.hostnames.slice(0, 5).map(h => (
                  <div key={h} style={{ fontSize: 8, color: "#64d2ff", padding: "2px 0", borderBottom: "1px solid #0e1424", wordBreak: "break-all" }}>{h}</div>
                ))}
                {selDev.hostnames.length > 5 && <div style={{ fontSize: 7, color: "#3a4555", marginTop: 2 }}>+{selDev.hostnames.length - 5} más</div>}
              </div>
            )}

            {selDev.cpes && selDev.cpes.length > 0 && (
              <div style={{ padding: "0 14px 6px" }}>
                <div style={{ fontSize: 6, color: "#3a4555", letterSpacing: 1, marginBottom: 4 }}>CPEs DETECTADOS</div>
                {selDev.cpes.slice(0, 4).map((c, i) => (
                  <div key={i} style={{ fontSize: 7, color: "#8e8e93", padding: "2px 0", borderBottom: "1px solid #0e1424", fontFamily: "monospace", wordBreak: "break-all" }}>{c}</div>
                ))}
              </div>
            )}

            {selDev.ssl && (
              <div style={{ margin: "4px 14px", background: selDev.ssl.grade === "A+" || selDev.ssl.grade === "A" ? "#32d74b08" : "#ff2d5508", border: `1px solid ${selDev.ssl.grade === "A+" || selDev.ssl.grade === "A" ? "#32d74b22" : "#ff2d5522"}`, borderRadius: 6, padding: "6px 8px", display: "flex", justifyContent: "space-between" }}>
                <span style={{ fontSize: 9, color: "#8e8e93" }}>🔒 SSL/TLS</span>
                <span style={{ fontSize: 10, fontWeight: 800, color: selDev.ssl.grade === "A+" || selDev.ssl.grade === "A" ? "#32d74b" : "#ff2d55" }}>{selDev.ssl.grade}</span>
                <span style={{ fontSize: 8, color: "#4a5568" }}>Exp: {selDev.ssl.expires}</span>
              </div>
            )}

            <div style={{ padding: "6px 14px" }}>
              <div style={{ fontSize: 7, color: "#3a4555", letterSpacing: 2, marginBottom: 5 }}>PUERTOS ({selDev.open.length})</div>
              {selDev.open.map(p => (
                <div key={p.port} style={{ background: "#060810", borderRadius: 5, padding: "6px 8px", marginBottom: 3, borderLeft: `3px solid ${catColor(p.cat)}` }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <span style={{ fontSize: 10, fontWeight: 700 }}><span style={{ color: rc(p.r) }}>{p.port}</span> <span style={{ color: "#4a5568" }}>/ {p.n}</span></span>
                    <span style={{ fontSize: 6, padding: "1px 4px", borderRadius: 3, background: `${rc(p.r)}12`, color: rc(p.r), fontWeight: 600 }}>{p.r}</span>
                  </div>
                  <div style={{ fontSize: 8, color: "#4a5568", marginTop: 2, fontStyle: "italic" }}>{p.banner}</div>
                </div>
              ))}
            </div>

            {selDev.vulns.length > 0 && (
              <div style={{ padding: "6px 14px" }}>
                <div style={{ fontSize: 7, color: "#ff2d55", letterSpacing: 2, marginBottom: 5 }}>⚠ CVEs ({selDev.vulns.length})</div>
                {selDev.vulns.map(v => (
                  <div key={v.id} style={{ background: "#ff2d5508", border: "1px solid #ff2d5518", borderRadius: 5, padding: "6px 8px", marginBottom: 3 }}>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                      <span style={{ fontSize: 9, color: "#e5e5e7", fontWeight: 600 }}>{v.name}</span>
                      <span style={{ fontSize: 11, fontWeight: 900, color: rc(v.sev), fontFamily: "'Orbitron'" }}>{v.s}</span>
                    </div>
                    <div style={{ fontSize: 8, color: "#8e8e93", marginTop: 2 }}>{v.desc}</div>
                    <div style={{ fontSize: 7, color: "#4a5568", marginTop: 2 }}>{v.id} • {v.sev}</div>
                  </div>
                ))}
              </div>
            )}

            {/* ── IA PENTEST PANEL ── */}
            <div style={{ padding: "8px 14px 16px" }}>
              <button
                onClick={() => { setAiResult(null); askAI(selDev); }}
                disabled={aiLoading && aiTarget === selDev.ip}
                style={{
                  width: "100%", padding: "9px 0",
                  background: (aiLoading && aiTarget === selDev.ip) ? "#1a2540" : "linear-gradient(135deg,#7a1a1a18,#ff2d5512)",
                  border: "1px solid #ff2d5530", borderRadius: 8,
                  color: (aiLoading && aiTarget === selDev.ip) ? "#4a5568" : "#ff6b6b",
                  fontSize: 10, fontFamily: "inherit", cursor: (aiLoading && aiTarget === selDev.ip) ? "wait" : "pointer",
                  fontWeight: 700, letterSpacing: 1,
                  display: "flex", alignItems: "center", justifyContent: "center", gap: 6,
                }}>
                {(aiLoading && aiTarget === selDev.ip) ? "⟳ Analizando..." : "🧠 Plan de Pentest con IA"}
              </button>

              {aiResult && aiTarget === selDev.ip && (
                <div style={{
                  marginTop: 8, background: "#04060c",
                  border: "1px solid #ff2d5518", borderLeft: "2px solid #ff2d55",
                  borderRadius: 8, padding: 10, maxHeight: 480, overflowY: "auto",
                  fontSize: 8.5, lineHeight: 1.85, color: "#c8ccd4",
                  whiteSpace: "pre-wrap", wordBreak: "break-word", fontFamily: "inherit",
                }}>
                  {aiLoading && <span style={{ color: "#32d74b", animation: "blink 1s step-end infinite" }}>▌ </span>}
                  {aiResult}
                  {!aiLoading && (
                    <button
                      onClick={() => navigator.clipboard.writeText(aiResult)}
                      style={{
                        display: "block", marginTop: 10, width: "100%",
                        background: "transparent", border: "1px solid #1a2540",
                        borderRadius: 5, padding: "4px 0", color: "#4a5568",
                        fontSize: 8, fontFamily: "inherit", cursor: "pointer",
                      }}>
                      Copiar análisis
                    </button>
                  )}
                </div>
              )}
            </div>
          </aside>
        )}
      </div>
    </div>
  );
}
