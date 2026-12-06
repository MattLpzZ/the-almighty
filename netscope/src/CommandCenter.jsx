import { useState, useRef, useEffect } from "react";
import { useWorkspace } from "./context/WorkspaceContext.jsx";
import Overview       from "./pages/Overview.jsx";
import NetScopeApp    from "./NetScopeApp.jsx";
import TargetProfiler from "./pages/TargetProfiler.jsx";
import ExposedSearch  from "./components/ExposedSearch.jsx";
import LeadHunter     from "./pages/LeadHunter.jsx";
import DorkGenerator  from "./pages/DorkGenerator.jsx";
import BINChecker     from "./pages/BINChecker.jsx";
import AIPanel        from "./components/AIPanel.jsx";

// ── Nav definition ──────────────────────────────────────────────────────────
const NAV = [
  { section: "Intelligence", items: [
    { id:"overview",  icon:"◈", label:"Overview"       },
    { id:"scanner",   icon:"⬡", label:"IP Scanner"     },
    { id:"domain",    icon:"⊙", label:"Domain Intel"   },
    { id:"recon",     icon:"◎", label:"Exposed Search" },
  ]},
  { section: "OSINT", items: [
    { id:"username",  icon:"◉", label:"Username Hunter", badge:"NEW", coming:true },
    { id:"email",     icon:"⟐", label:"Email OSINT",    badge:"NEW", coming:true },
    { id:"phone",     icon:"⊛", label:"Phone Lookup",   badge:"NEW", coming:true },
    { id:"dorks",     icon:"◇", label:"Dork Generator" },
  ]},
  { section: "Vulnerabilities", items: [
    { id:"cve",       icon:"◬", label:"CVE Hunter"     },
    { id:"breach",    icon:"⬟", label:"Breach Scope",  coming:true  },
    { id:"bin",       icon:"◉", label:"BIN Checker"    },
  ]},
];

// Map page id → component
const COMPONENTS = {
  scanner:  NetScopeApp,
  domain:   TargetProfiler,
  recon:    ExposedSearch,
  cve:      LeadHunter,
  dorks:    DorkGenerator,
  bin:      BINChecker,
};

function ComingSoon({ label }) {
  return (
    <div style={{ flex:1, display:"flex", alignItems:"center", justifyContent:"center", flexDirection:"column", gap:12 }}>
      <div style={{ width:48, height:48, borderRadius:12, background:"#111", border:"1px solid #222", display:"flex", alignItems:"center", justifyContent:"center", fontSize:22 }}>🔜</div>
      <div style={{ fontFamily:"var(--font-mono)", fontSize:11, color:"#444", letterSpacing:2 }}>{label.toUpperCase()} — COMING SOON</div>
      <div style={{ fontSize:11, color:"#333", maxWidth:300, textAlign:"center", lineHeight:1.6 }}>
        This tool is under development. Want to build it? Open an issue on GitHub.
      </div>
      <a
        href="https://github.com/MattLpzZ/the-almighty/issues"
        target="_blank"
        rel="noreferrer"
        style={{
          fontFamily:"var(--font-mono)", fontSize:9, letterSpacing:1,
          padding:"7px 14px", borderRadius:6,
          background:"transparent", border:"1px solid #282828",
          color:"#888", textDecoration:"none",
          transition:"all .12s",
        }}
      >
        CONTRIBUTE ON GITHUB →
      </a>
    </div>
  );
}

export default function CommandCenter() {
  const { activeTarget, setActiveTarget, findings, cves } = useWorkspace();
  const [page,     setPage]     = useState("overview");
  const [draft,    setDraft]    = useState("");
  const [aiOpen,   setAiOpen]   = useState(false);
  const [mounted,  setMounted]  = useState(new Set(["overview"]));
  const inputRef = useRef(null);

  function navigate(id) {
    if (id === page) return;
    setPage(id);
    setMounted(s => new Set([...s, id]));
  }

  function confirmTarget() {
    const v = draft.trim();
    if (v) { setActiveTarget(v); setDraft(""); inputRef.current?.blur(); }
  }

  const totalFindings = findings.length + cves.length;

  const CSS = `
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&family=Geist+Mono:wght@400;500;700&display=swap');
    :root {
      --bg: #000; --surface: #0a0a0a; --surface2: #111;
      --border: #1a1a1a; --border2: #222;
      --text-1: #fff; --text-2: #888; --text-3: #444;
      --green: #22c55e; --amber: #f59e0b; --red: #ef4444; --blue: #3b82f6;
      --font-body: 'Inter', system-ui, sans-serif;
      --font-mono: 'Geist Mono', 'IBM Plex Mono', monospace;
    }
    *, *::before, *::after { box-sizing:border-box; margin:0; padding:0; }
    html, body { height:100%; background:#000; color:#fff; font-family:var(--font-body); }
    ::-webkit-scrollbar { width:3px; }
    ::-webkit-scrollbar-track { background:#000; }
    ::-webkit-scrollbar-thumb { background:#1a1a1a; border-radius:2px; }
    button, input { font-family:inherit; }
    .nav-item:hover { background:var(--surface) !important; color:var(--text-1) !important; }
    .tool-card:hover .tool-arrow { opacity:1 !important; }
  `;

  return (
    <div style={{ width:"100vw", height:"100vh", background:"#000", display:"flex", flexDirection:"column", overflow:"hidden" }}>
      <style>{CSS}</style>

      {/* ── TOPBAR ── */}
      <header style={{
        position:"fixed", top:0, left:0, right:0, height:48,
        background:"rgba(0,0,0,.85)", backdropFilter:"blur(12px)",
        borderBottom:"1px solid #1a1a1a",
        display:"flex", alignItems:"center", padding:"0 20px", gap:16,
        zIndex:200,
      }}>
        {/* Logo */}
        <div style={{ display:"flex", alignItems:"center", gap:8, fontFamily:"var(--font-mono)", fontSize:11, fontWeight:700, letterSpacing:3, color:"#fff", flexShrink:0 }}>
          <div style={{ width:6, height:6, borderRadius:"50%", background:"#fff" }} />
          The Almighty
        </div>

        <div style={{ width:1, height:18, background:"#222" }} />

        {/* Target input */}
        <div style={{
          display:"flex", alignItems:"center", gap:8, flex:1, maxWidth:400,
          border:"1px solid #222", borderRadius:6,
          padding:"0 10px", height:30, background:"#0a0a0a",
        }}>
          <span style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#444", letterSpacing:1, whiteSpace:"nowrap" }}>TARGET</span>
          <input
            ref={inputRef}
            value={draft || activeTarget}
            onChange={e => setDraft(e.target.value)}
            onFocus={e => { setDraft(e.target.value); e.target.select(); }}
            onKeyDown={e => {
              if (e.key === "Enter") confirmTarget();
              if (e.key === "Escape") { setDraft(""); inputRef.current?.blur(); }
            }}
            onBlur={() => setDraft("")}
            placeholder="domain.com or IP address"
            style={{
              flex:1, background:"none", border:"none", outline:"none",
              color:"#fff", fontFamily:"var(--font-mono)", fontSize:11,
            }}
          />
          {activeTarget && (
            <button
              onClick={() => { setActiveTarget(""); setDraft(""); }}
              style={{ background:"none", border:"none", color:"#444", fontSize:11, cursor:"pointer", padding:0 }}>
              ✕
            </button>
          )}
        </div>

        {/* Right side */}
        <div style={{ marginLeft:"auto", display:"flex", alignItems:"center", gap:10 }}>
          <div style={{ display:"flex", alignItems:"center", gap:5, fontFamily:"var(--font-mono)", fontSize:9, color:"#444", letterSpacing:1 }}>
            <span style={{ width:5, height:5, borderRadius:"50%", background:"#22c55e", boxShadow:"0 0 6px #22c55e" }} />
            APIS LIVE
          </div>

          <div style={{ width:1, height:12, background:"#222" }} />

          <button
            style={{
              height:26, padding:"0 10px", borderRadius:5,
              border:"1px solid #222", background:"transparent",
              color:"#888", fontFamily:"var(--font-mono)", fontSize:9, letterSpacing:1, cursor:"pointer",
            }}>
            FINDINGS · {totalFindings}
          </button>

          <button
            onClick={() => setAiOpen(v => !v)}
            style={{
              height:26, padding:"0 10px", borderRadius:5,
              border:`1px solid ${aiOpen ? "#fff" : "#222"}`,
              background: aiOpen ? "#111" : "transparent",
              color: aiOpen ? "#fff" : "#888",
              fontFamily:"var(--font-mono)", fontSize:9, letterSpacing:1, cursor:"pointer",
            }}>
            AI
          </button>
        </div>
      </header>

      {/* ── BODY ── */}
      <div style={{ display:"flex", height:"100vh", paddingTop:48 }}>

        {/* ── SIDEBAR ── */}
        <nav style={{
          width:200, flexShrink:0,
          borderRight:"1px solid #1a1a1a",
          display:"flex", flexDirection:"column",
          padding:"12px 0",
          overflowY:"auto",
        }}>
          {NAV.map(({ section, items }) => (
            <div key={section}>
              <div style={{
                padding:"0 12px 4px", marginTop:12,
                fontFamily:"var(--font-mono)", fontSize:9,
                color:"#444", letterSpacing:1.5, textTransform:"uppercase",
              }}>{section}</div>

              {items.map(item => {
                const active = page === item.id;
                return (
                  <div
                    key={item.id}
                    className="nav-item"
                    onClick={() => navigate(item.id)}
                    style={{
                      display:"flex", alignItems:"center", gap:10,
                      padding:"7px 14px", cursor:"pointer",
                      color: active ? "#fff" : "#888",
                      fontSize:12, fontWeight:500,
                      background: active ? "#0a0a0a" : "transparent",
                      borderLeft: active ? "2px solid #fff" : "2px solid transparent",
                      transition:"all .1s",
                    }}
                  >
                    <span style={{ fontSize:13, width:16, textAlign:"center", flexShrink:0 }}>{item.icon}</span>
                    {item.label}
                    {item.badge && (
                      <span style={{
                        marginLeft:"auto", height:16, padding:"0 5px",
                        background:"#22c55e", border:"1px solid #22c55e",
                        borderRadius:3, fontFamily:"var(--font-mono)", fontSize:8,
                        color:"#000", fontWeight:700,
                        display:"flex", alignItems:"center",
                      }}>{item.badge}</span>
                    )}
                  </div>
                );
              })}
            </div>
          ))}

          {/* User */}
          <div style={{ marginTop:"auto", padding:"12px 14px", borderTop:"1px solid #1a1a1a" }}>
            <div style={{ display:"flex", alignItems:"center", gap:8 }}>
              <div style={{
                width:24, height:24, borderRadius:"50%",
                background:"#111", border:"1px solid #222",
                display:"flex", alignItems:"center", justifyContent:"center",
                fontSize:10, color:"#888",
              }}>M</div>
              <div>
                <div style={{ fontSize:11, fontWeight:500, color:"#fff" }}>MattLpzZ</div>
                <div style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#444" }}>RESEARCHER</div>
              </div>
            </div>
          </div>
        </nav>

        {/* ── MAIN ── */}
        <main style={{ flex:1, display:"flex", flexDirection:"column", overflow:"hidden", position:"relative" }}>

          {/* Page mount cache — keep all mounted pages in DOM */}
          <div style={{ display: page === "overview" ? "flex" : "none", flex:1, flexDirection:"column", overflow:"hidden" }}>
            <Overview onNavigate={navigate} />
          </div>

          {Object.entries(COMPONENTS).map(([id, Comp]) => (
            mounted.has(id) && (
              <div key={id} style={{ display: page === id ? "flex" : "none", flex:1, flexDirection:"column", overflow:"hidden" }}>
                <Comp />
              </div>
            )
          ))}

          {/* Coming soon pages */}
          {["username","email","phone","breach"].map(id => (
            mounted.has(id) && page === id && (
              <div key={id} style={{ display:"flex", flex:1, flexDirection:"column" }}>
                <ComingSoon label={NAV.flatMap(s=>s.items).find(i=>i.id===id)?.label || id} />
              </div>
            )
          ))}

          {/* AI Panel overlay */}
          {aiOpen && (
            <div style={{
              position:"absolute", top:0, right:0, bottom:0, width:360,
              background:"rgba(0,0,0,.97)", backdropFilter:"blur(12px)",
              borderLeft:"1px solid #1a1a1a", zIndex:100, overflow:"hidden",
              display:"flex", flexDirection:"column",
            }}>
              <AIPanel onNavigate={navigate} />
            </div>
          )}
        </main>
      </div>

      {/* ── FOOTER ── */}
      <footer style={{
        position:"fixed", bottom:0, left:200, right:0, height:32,
        background:"rgba(0,0,0,.9)", backdropFilter:"blur(8px)",
        borderTop:"1px solid #1a1a1a",
        display:"flex", alignItems:"center", padding:"0 20px", gap:12,
        zIndex:200,
      }}>
        <span style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#444", letterSpacing:1 }}>BY</span>
        <a
          href="https://github.com/MattLpzZ/the-almighty"
          target="_blank" rel="noreferrer"
          style={{
            display:"flex", alignItems:"center", gap:5,
            fontFamily:"var(--font-mono)", fontSize:9, color:"#888",
            textDecoration:"none", letterSpacing:1,
          }}
        >
          <svg viewBox="0 0 16 16" style={{ width:11, height:11, fill:"currentColor" }}>
            <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0016 8c0-4.42-3.58-8-8-8z"/>
          </svg>
          MattLpzZ / the-almighty
        </a>
        <div style={{ width:1, height:12, background:"#222" }} />
        <span style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#444" }}>MIT</span>
        <div style={{ marginLeft:"auto", fontFamily:"var(--font-mono)", fontSize:9, color:"#444" }}>v0.1.0-alpha</div>
      </footer>
    </div>
  );
}
