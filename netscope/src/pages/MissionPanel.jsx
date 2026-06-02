import { useState, useRef, useEffect } from "react";

const AI = "http://localhost:7860";

const PHASE_LABELS = {
  osint:      { label: "OSINT",          icon: "🔍", color: "#0a84ff" },
  dns:        { label: "DNS",            icon: "🌐", color: "#0a84ff" },
  subdomains: { label: "Subdominios",    icon: "🕸", color: "#bf5af2" },
  intel:      { label: "Deep Intel",     icon: "🕵", color: "#ff9f0a" },
  ports:      { label: "Puertos",        icon: "⬡",  color: "#32d74b" },
  web:        { label: "Web",            icon: "🌍", color: "#ffd60a" },
  cves:       { label: "CVEs",           icon: "⚠",  color: "#ff6b35" },
  attack:     { label: "Attack Profile", icon: "⚔",  color: "#ff2d55" },
  report:     { label: "Reporte",        icon: "📄", color: "#32d74b" },
  error:      { label: "Error",          icon: "✕",  color: "#ff2d55" },
};

function PhaseRow({ phase, status, msg }) {
  const meta   = PHASE_LABELS[phase] || { label: phase, icon: "▸", color: "#4a5568" };
  const colors = { running: meta.color, done: "#32d74b", warn: "#ffd60a", skip: "#2a3345", error: "#ff2d55" };
  const icons  = { running: "◌", done: "✓", warn: "⚠", skip: "—", error: "✕" };
  const color  = colors[status] || "#4a5568";
  return (
    <div style={{ display: "flex", alignItems: "flex-start", gap: 10, padding: "6px 0",
                  borderBottom: "1px solid #0a0e18", opacity: status === "skip" ? 0.4 : 1 }}>
      <div style={{ width: 18, height: 18, borderRadius: "50%", background: `${color}18`,
                    border: `1px solid ${color}44`, display: "flex", alignItems: "center",
                    justifyContent: "center", flexShrink: 0, marginTop: 1 }}>
        <span style={{ fontSize: 8, color,
                       display: "inline-block",
                       animation: status === "running" ? "spin 1s linear infinite" : "none" }}>
          {icons[status] || "▸"}
        </span>
      </div>
      <div style={{ flex: 1, minWidth: 0 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 6, marginBottom: 2 }}>
          <span style={{ fontSize: 7, color: meta.color, fontWeight: 700, letterSpacing: 1.5 }}>
            {meta.icon} {meta.label.toUpperCase()}
          </span>
          <span style={{ fontSize: 6, color, background: `${color}10`,
                         padding: "1px 5px", borderRadius: 3, letterSpacing: 1 }}>
            {status.toUpperCase()}
          </span>
        </div>
        <div style={{ fontSize: 9, color: "#6a7585", lineHeight: 1.5, wordBreak: "break-word" }}>{msg}</div>
      </div>
    </div>
  );
}

function RiskGauge({ score }) {
  const color = score < 30 ? "#ff2d55" : score < 60 ? "#ffd60a" : "#32d74b";
  const label = score < 30 ? "CRÍTICO" : score < 60 ? "ALTO" : score < 80 ? "MEDIO" : "BAJO";
  return (
    <div style={{ display: "flex", flexDirection: "column", alignItems: "center", gap: 4 }}>
      <div style={{ fontSize: 36, fontFamily: "'Orbitron',monospace", fontWeight: 900, color,
                    textShadow: `0 0 20px ${color}60` }}>
        {score}
      </div>
      <div style={{ fontSize: 7, color, letterSpacing: 3, fontWeight: 700 }}>{label}</div>
      <div style={{ fontSize: 7, color: "#4a5568", letterSpacing: 1 }}>RISK SCORE / 100</div>
    </div>
  );
}

export default function MissionPanel({ onBack }) {
  const [target,      setTarget]      = useState("");
  const [instruction, setInstruction] = useState("");
  const [running,     setRunning]     = useState(false);
  const [phases,      setPhases]      = useState([]);
  const [report,      setReport]      = useState(null);
  const [score,       setScore]       = useState(null);
  const [savedPath,   setSavedPath]   = useState("");
  const [exportFmt,   setExportFmt]   = useState(null);
  const [intelData,   setIntelData]   = useState(null);
  const [attackData,  setAttackData]  = useState(null);
  const [activeTab,   setActiveTab]   = useState("report");
  const abortRef  = useRef(null);
  const scrollRef = useRef(null);

  useEffect(() => {
    if (scrollRef.current) scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
  }, [phases]);

  function upsertPhase(phase, status, msg) {
    setPhases(prev => {
      const idx = prev.findLastIndex(p => p.phase === phase);
      if (idx >= 0 && prev[idx].status === "running") {
        const updated = [...prev];
        updated[idx] = { phase, status, msg };
        return updated;
      }
      return [...prev, { phase, status, msg }];
    });
  }

  async function startMission() {
    if (!target.trim() || running) return;
    abortRef.current?.abort();
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setRunning(true);
    setPhases([]);
    setReport(null);
    setScore(null);
    setSavedPath("");
    setIntelData(null);
    setAttackData(null);
    setActiveTab("report");

    try {
      const resp = await fetch(`${AI}/api/mission/start`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: target.trim(), instruction: instruction.trim() }),
        signal: ctrl.signal,
      });
      const reader  = resp.body.getReader();
      const decoder = new TextDecoder();
      let buf = "";

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        const lines = buf.split("\n");
        buf = lines.pop();
        for (const line of lines) {
          if (!line.startsWith("data: ")) continue;
          let data; try { data = JSON.parse(line.slice(6)); } catch { continue; }

          if (data.type === "mission_event") {
            upsertPhase(data.phase, data.status, data.msg);
            if (data.data?.report) {
              setReport(data.data.report);
              setSavedPath(data.data.path || "");
            }
            if (data.data?.intel)  setIntelData(data.data.intel);
            if (data.data?.attack) setAttackData(data.data.attack);
          } else if (data.type === "mission_complete") {
            setScore(data.score);
          }
        }
      }
    } catch (e) {
      if (e.name !== "AbortError") {
        setPhases(prev => [...prev, { phase: "error", status: "error", msg: "Error de conexión con el servidor" }]);
      }
    } finally {
      setRunning(false);
      abortRef.current = null;
    }
  }

  async function exportReport(fmt) {
    if (!report) return;
    setExportFmt(fmt);
    try {
      const resp = await fetch(`${AI}/api/report/export`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ content: report, format: fmt, title: `Pentest ${target}` }),
      });
      if (!resp.ok) return;
      const blob = await resp.blob();
      const url  = URL.createObjectURL(blob);
      const a    = document.createElement("a");
      a.href     = url;
      a.download = `pentest-${target.replace(/[^a-z0-9]/gi, "-")}-${Date.now()}.${fmt}`;
      a.click();
      URL.revokeObjectURL(url);
    } catch { /* silent */ }
    finally { setExportFmt(null); }
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", height: "100vh",
                  background: "#060810", color: "#e5e5e7",
                  fontFamily: "'IBM Plex Mono','JetBrains Mono',monospace" }}>
      <style>{`
        @keyframes spin { to { transform: rotate(360deg) } }
        @keyframes fadeIn { from { opacity:0; transform:translateY(4px) } to { opacity:1; transform:none } }
        ::-webkit-scrollbar { width: 3px } ::-webkit-scrollbar-thumb { background: #12182a }
      `}</style>

      {/* HEADER */}
      <div style={{ height: 44, display: "flex", alignItems: "center", gap: 10,
                    padding: "0 16px", borderBottom: "1px solid #0e1424", flexShrink: 0 }}>
        <span style={{ fontFamily: "'Orbitron',monospace", fontSize: 11, fontWeight: 900,
                        color: "#ff2d55", letterSpacing: 3 }}>MISSION</span>
        <span style={{ fontSize: 7, color: "#ff2d5560", letterSpacing: 2 }}>ORCHESTRATOR</span>
        <div style={{ flex: 1 }} />
        {running && (
          <button onClick={() => abortRef.current?.abort()}
                  style={{ background: "#ff2d5510", border: "1px solid #ff2d5540",
                           borderRadius: 5, color: "#ff2d55", fontSize: 9,
                           padding: "4px 12px", cursor: "pointer", letterSpacing: 1 }}>
            ⏹ ABORT
          </button>
        )}
      </div>

      <div style={{ flex: 1, display: "flex", overflow: "hidden" }}>

        {/* LEFT — Target input + Phase log */}
        <div style={{ width: 340, borderRight: "1px solid #0e1424", display: "flex",
                      flexDirection: "column", flexShrink: 0 }}>

          <div style={{ padding: 14, borderBottom: "1px solid #0e1424" }}>
            <div style={{ fontSize: 7, color: "#4a5568", letterSpacing: 2, marginBottom: 6 }}>OBJETIVO</div>
            <input
              value={target}
              onChange={e => setTarget(e.target.value)}
              onKeyDown={e => e.key === "Enter" && !e.shiftKey && startMission()}
              placeholder="192.168.1.1 o empresa.com"
              style={{ width: "100%", background: "#0a0e18", border: "1px solid #12182a",
                       borderRadius: 6, padding: "8px 10px", color: "#e5e5e7", fontSize: 10,
                       fontFamily: "inherit", outline: "none", boxSizing: "border-box" }}
            />
            <div style={{ fontSize: 7, color: "#4a5568", letterSpacing: 2, margin: "10px 0 6px" }}>
              INSTRUCCIÓN (opcional)
            </div>
            <textarea
              value={instruction}
              onChange={e => setInstruction(e.target.value)}
              placeholder='ej: "enfócate en el panel admin" · "busca SQLi"'
              rows={2}
              style={{ width: "100%", background: "#0a0e18", border: "1px solid #12182a",
                       borderRadius: 6, padding: "8px 10px", color: "#8a9bb0", fontSize: 9,
                       fontFamily: "inherit", outline: "none", resize: "none",
                       boxSizing: "border-box", lineHeight: 1.5 }}
            />
            <button
              onClick={running ? () => abortRef.current?.abort() : startMission}
              disabled={!target.trim() && !running}
              style={{
                marginTop: 10, width: "100%", padding: "10px",
                background: running ? "#ff2d5518" : target.trim() ? "linear-gradient(135deg,#ff2d55,#c41230)" : "#0a0e18",
                border: `1px solid ${running ? "#ff2d5544" : target.trim() ? "#ff2d55" : "#12182a"}`,
                borderRadius: 7, color: running ? "#ff2d55" : target.trim() ? "#fff" : "#4a5568",
                fontSize: 10, fontWeight: 700, letterSpacing: 2, cursor: (!target.trim() && !running) ? "default" : "pointer",
                fontFamily: "'Orbitron',monospace",
              }}>
              {running ? "⏹ ABORTAR MISIÓN" : "▶ INICIAR MISIÓN"}
            </button>
          </div>

          {/* Phases log */}
          <div ref={scrollRef} style={{ flex: 1, overflowY: "auto", padding: "10px 14px" }}>
            {phases.length === 0 && !running && (
              <div style={{ display: "flex", flexDirection: "column", alignItems: "center",
                            justifyContent: "center", height: "100%", gap: 8, opacity: 0.3 }}>
                <div style={{ fontSize: 28, color: "#ff2d55" }}>◎</div>
                <div style={{ fontSize: 8, color: "#4a5568", letterSpacing: 2, textAlign: "center" }}>
                  INTRODUCE UN OBJETIVO<br />Y PULSA INICIAR MISIÓN
                </div>
              </div>
            )}
            {phases.map((p, i) => (
              <PhaseRow key={i} phase={p.phase} status={p.status} msg={p.msg} />
            ))}
          </div>

          {/* Risk score */}
          {score !== null && (
            <div style={{ padding: 16, borderTop: "1px solid #0e1424", textAlign: "center",
                          animation: "fadeIn .4s ease" }}>
              <RiskGauge score={score} />
            </div>
          )}
        </div>

        {/* RIGHT — Tabbed panel */}
        <div style={{ flex: 1, display: "flex", flexDirection: "column", overflow: "hidden" }}>

          {/* Tab bar */}
          {(report || intelData || attackData) && (
            <div style={{ display: "flex", borderBottom: "1px solid #0e1424", flexShrink: 0 }}>
              {[
                ["report", "📄 Reporte",    !!report],
                ["intel",  "🕵 Deep Intel", !!intelData],
                ["attack", "⚔ Attack",      !!attackData],
              ].filter(([,,available]) => available).map(([id, label]) => (
                <button key={id} onClick={() => setActiveTab(id)}
                        style={{ padding: "8px 14px", fontSize: 8, letterSpacing: 1,
                                 background: activeTab === id ? "#0a0e18" : "transparent",
                                 border: "none",
                                 borderBottom: activeTab === id ? "2px solid #ff2d55" : "2px solid transparent",
                                 color: activeTab === id ? "#e5e5e7" : "#4a5568",
                                 cursor: "pointer", fontFamily: "inherit" }}>
                  {label}
                </button>
              ))}
            </div>
          )}

          {/* REPORT TAB */}
          {activeTab === "report" && report && (
            <>
              <div style={{ padding: "8px 14px", borderBottom: "1px solid #0e1424",
                            display: "flex", alignItems: "center", gap: 8, flexShrink: 0 }}>
                <span style={{ fontSize: 7, color: "#32d74b", letterSpacing: 2, flex: 1 }}>
                  ✓ INFORME — {savedPath.split(/[\\/]/).pop() || ""}
                </span>
                {[["TXT","txt"],["PDF","pdf"],["Word","docx"]].map(([label, fmt]) => (
                  <button key={fmt} onClick={() => exportReport(fmt)} disabled={exportFmt !== null}
                          style={{ background: "#0a0e18", border: "1px solid #12182a",
                                   borderRadius: 5, color: exportFmt === fmt ? "#32d74b" : "#4a5568",
                                   fontSize: 8, padding: "4px 10px", cursor: "pointer" }}>
                    {exportFmt === fmt ? "..." : `⬇ ${label}`}
                  </button>
                ))}
              </div>
              <div style={{ flex: 1, overflowY: "auto", padding: "16px 20px" }}>
                <pre style={{ fontSize: 9, color: "#8a9bb0", lineHeight: 1.8,
                              whiteSpace: "pre-wrap", wordBreak: "break-word",
                              fontFamily: "inherit", margin: 0 }}>{report}</pre>
              </div>
            </>
          )}

          {/* INTEL TAB */}
          {activeTab === "intel" && intelData && (
            <div style={{ flex: 1, overflowY: "auto", padding: "14px 16px" }}>

              {Object.keys(intelData.dorks || {}).length > 0 && (
                <div style={{ marginBottom: 20 }}>
                  <div style={{ fontSize: 8, color: "#ff9f0a", letterSpacing: 2, fontWeight: 700, marginBottom: 10 }}>
                    🎯 DORK ARSENAL — CLICK PARA ABRIR EN GOOGLE
                  </div>
                  {Object.entries(intelData.dorks).map(([cat, dorks]) => (
                    <div key={cat} style={{ marginBottom: 12 }}>
                      <div style={{ fontSize: 7, color: "#4a5568", letterSpacing: 1.5, marginBottom: 6 }}>{cat.toUpperCase()}</div>
                      <div style={{ display: "flex", flexWrap: "wrap", gap: 4 }}>
                        {dorks.map((d, i) => (
                          <button key={i} title={d}
                            onClick={() => window.open(`https://www.google.com/search?q=${encodeURIComponent(d)}`, "_blank")}
                            style={{ background: "#0a0e18", border: "1px solid #1a2035",
                                     borderRadius: 4, color: "#6a7585", fontSize: 7,
                                     padding: "3px 8px", cursor: "pointer", maxWidth: 260,
                                     overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap",
                                     textAlign: "left" }}>
                            {d.length > 45 ? d.slice(0,45)+"…" : d}
                          </button>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              )}

              {intelData.breaches?.length > 0 && (
                <div style={{ marginBottom: 16 }}>
                  <div style={{ fontSize: 8, color: "#ff2d55", letterSpacing: 2, fontWeight: 700, marginBottom: 8 }}>
                    💧 BRECHAS HIBP ({intelData.breaches.length})
                  </div>
                  {intelData.breaches.map((b, i) => (
                    <div key={i} style={{ background: "#0a0e18", border: "1px solid #1a0a0e",
                                          borderRadius: 6, padding: "8px 10px", marginBottom: 6 }}>
                      <div style={{ fontSize: 9, color: "#ff2d55", fontWeight: 700 }}>{b.name}</div>
                      <div style={{ fontSize: 8, color: "#6a7585", marginTop: 2 }}>
                        {b.date} · {(b.count||0).toLocaleString()} registros · {(b.data_types||[]).join(", ")}
                      </div>
                    </div>
                  ))}
                </div>
              )}

              {intelData.github_hits?.length > 0 && (
                <div style={{ marginBottom: 16 }}>
                  <div style={{ fontSize: 8, color: "#ffd60a", letterSpacing: 2, fontWeight: 700, marginBottom: 8 }}>
                    🐙 GITHUB — CÓDIGO PÚBLICO ({intelData.github_hits.length})
                  </div>
                  {intelData.github_hits.map((g, i) => (
                    <div key={i} style={{ background: "#0a0e18", border: "1px solid #1a180a",
                                          borderRadius: 6, padding: "8px 10px", marginBottom: 6 }}>
                      <a href={g.url} target="_blank" rel="noreferrer"
                         style={{ fontSize: 9, color: "#ffd60a", textDecoration: "none" }}>
                        {g.repo} → {g.file}
                      </a>
                      <div style={{ fontSize: 7, color: "#4a5568", marginTop: 2 }}>{g.path}</div>
                    </div>
                  ))}
                </div>
              )}

              {intelData.leaks?.length > 0 && (
                <div style={{ marginBottom: 16 }}>
                  <div style={{ fontSize: 8, color: "#ff6b35", letterSpacing: 2, fontWeight: 700, marginBottom: 8 }}>
                    💧 LEAKIX ({intelData.leaks.length})
                  </div>
                  {intelData.leaks.map((lk, i) => (
                    <div key={i} style={{ background: "#0a0e18", border: "1px solid #1a100a",
                                          borderRadius: 6, padding: "8px 10px", marginBottom: 6 }}>
                      <div style={{ fontSize: 9, color: "#ff6b35" }}>[{(lk.severity||"").toUpperCase()}] {lk.plugin} — {lk.host}</div>
                      <div style={{ fontSize: 8, color: "#6a7585", marginTop: 2 }}>{lk.summary}</div>
                    </div>
                  ))}
                </div>
              )}

              {intelData.wayback?.length > 0 && (
                <div style={{ marginBottom: 16 }}>
                  <div style={{ fontSize: 8, color: "#bf5af2", letterSpacing: 2, fontWeight: 700, marginBottom: 8 }}>
                    🕰 WAYBACK ({intelData.wayback.length} URLs históricas)
                  </div>
                  {intelData.wayback.slice(0,10).map((w, i) => (
                    <div key={i} style={{ fontSize: 8, color: "#6a7585", padding: "2px 0",
                                          borderBottom: "1px solid #0a0e18" }}>
                      <span style={{ color: "#4a5568", marginRight: 8 }}>{w.date}</span>{w.url}
                    </div>
                  ))}
                </div>
              )}

              {intelData.reverse_ip?.length > 0 && (
                <div style={{ marginBottom: 16 }}>
                  <div style={{ fontSize: 8, color: "#32d74b", letterSpacing: 2, fontWeight: 700, marginBottom: 8 }}>
                    🔄 REVERSE IP ({intelData.reverse_ip.length} dominios)
                  </div>
                  <div style={{ display: "flex", flexWrap: "wrap", gap: 4 }}>
                    {intelData.reverse_ip.map((d, i) => (
                      <span key={i} style={{ background: "#0a0e18", border: "1px solid #0a180e",
                                             borderRadius: 4, padding: "2px 8px",
                                             fontSize: 8, color: "#32d74b" }}>{d}</span>
                    ))}
                  </div>
                </div>
              )}

            </div>
          )}

          {/* ATTACK TAB */}
          {activeTab === "attack" && attackData && (
            <div style={{ flex: 1, overflowY: "auto", padding: "14px 16px" }}>

              {attackData.priority?.length > 0 && (
                <div style={{ marginBottom: 20 }}>
                  <div style={{ fontSize: 8, color: "#ff2d55", letterSpacing: 2, fontWeight: 700, marginBottom: 8 }}>
                    ⚡ PRIORIDAD DE ATAQUE
                  </div>
                  {attackData.priority.map((p, i) => (
                    <div key={i} style={{ fontSize: 9, color: "#8a9bb0", padding: "4px 0",
                                          borderBottom: "1px solid #0a0e18" }}>{p}</div>
                  ))}
                </div>
              )}

              {attackData.kill_chain?.length > 0 && (
                <div style={{ marginBottom: 20 }}>
                  <div style={{ fontSize: 8, color: "#ff2d55", letterSpacing: 2, fontWeight: 700, marginBottom: 10 }}>
                    ⚔ KILL CHAIN
                  </div>
                  {attackData.kill_chain.map((step, i) => (
                    <div key={i} style={{ display: "flex", gap: 10, marginBottom: 10 }}>
                      <div style={{ width: 22, height: 22, borderRadius: "50%",
                                    background: "#ff2d5518", border: "1px solid #ff2d5540",
                                    display: "flex", alignItems: "center", justifyContent: "center",
                                    flexShrink: 0, fontSize: 8, color: "#ff2d55", fontWeight: 700 }}>
                        {step.n}
                      </div>
                      <div>
                        <div style={{ fontSize: 8, color: "#ff2d55", fontWeight: 700, marginBottom: 2 }}>{step.phase}</div>
                        <div style={{ fontSize: 9, color: "#8a9bb0", lineHeight: 1.5 }}>{step.action}</div>
                      </div>
                    </div>
                  ))}
                </div>
              )}

              {attackData.msf_modules?.length > 0 && (
                <div style={{ marginBottom: 20 }}>
                  <div style={{ fontSize: 8, color: "#ff6b35", letterSpacing: 2, fontWeight: 700, marginBottom: 8 }}>
                    💥 METASPLOIT MODULES
                  </div>
                  {attackData.msf_modules.map((m, i) => (
                    <div key={i} style={{ background: "#0a0e18", border: "1px solid #1a100a",
                                          borderRadius: 6, padding: "10px 12px", marginBottom: 8 }}>
                      <div style={{ fontSize: 9, color: "#ff6b35", fontWeight: 700, marginBottom: 4 }}>
                        {m.cve} (CVSS {m.score}) — {m.desc}
                      </div>
                      <pre style={{ fontSize: 8, color: "#32d74b", background: "#060810",
                                    border: "1px solid #0a180e", borderRadius: 4,
                                    padding: "6px 8px", margin: 0, whiteSpace: "pre-wrap" }}>
                        {m.cmd}
                      </pre>
                    </div>
                  ))}
                </div>
              )}

              {attackData.default_creds?.length > 0 && (
                <div style={{ marginBottom: 20 }}>
                  <div style={{ fontSize: 8, color: "#ffd60a", letterSpacing: 2, fontWeight: 700, marginBottom: 8 }}>
                    🔑 CREDENCIALES POR DEFECTO
                  </div>
                  {attackData.default_creds.map((d, i) => (
                    <div key={i} style={{ marginBottom: 8 }}>
                      <div style={{ fontSize: 8, color: "#ffd60a", marginBottom: 4 }}>{d.service}:{d.port}</div>
                      {d.creds.map(([u, p], j) => (
                        <div key={j} style={{ fontSize: 8, color: "#6a7585", fontFamily: "monospace", padding: "2px 0" }}>
                          usuario: <span style={{ color: "#32d74b" }}>{u || "(vacío)"}</span>
                          {" "}/ pass: <span style={{ color: "#32d74b" }}>{p || "(vacío)"}</span>
                        </div>
                      ))}
                    </div>
                  ))}
                </div>
              )}

              {attackData.phishing?.length > 0 && (
                <div style={{ marginBottom: 20 }}>
                  <div style={{ fontSize: 8, color: "#bf5af2", letterSpacing: 2, fontWeight: 700, marginBottom: 8 }}>
                    🎣 INGENIERÍA SOCIAL
                  </div>
                  {attackData.phishing.map((ph, i) => (
                    <div key={i} style={{ background: "#0a0e18", border: "1px solid #150a1a",
                                          borderRadius: 6, padding: "8px 10px", marginBottom: 8 }}>
                      <div style={{ fontSize: 9, color: "#bf5af2", fontWeight: 700, marginBottom: 4 }}>{ph.type}</div>
                      <div style={{ fontSize: 9, color: "#8a9bb0", marginBottom: 4 }}>{ph.vector}</div>
                      <div style={{ fontSize: 7, color: "#4a5568" }}>🎯 {ph.target}</div>
                    </div>
                  ))}
                </div>
              )}

            </div>
          )}

          {/* Empty state */}
          {!report && !intelData && !attackData && (
            <div style={{ flex: 1, display: "flex", alignItems: "center", justifyContent: "center",
                          flexDirection: "column", gap: 10, opacity: 0.2 }}>
              <div style={{ fontSize: 48, color: "#ff2d55" }}>◎</div>
              <div style={{ fontSize: 8, color: "#4a5568", letterSpacing: 3 }}>RESULTADOS APARECERÁN AQUÍ</div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
