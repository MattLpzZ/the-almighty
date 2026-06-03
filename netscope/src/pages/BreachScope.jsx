import { useState, useEffect, useCallback, useMemo } from "react";
import BoardButton from "../components/BoardButton.jsx";

const HIBP_BREACHES  = "https://haveibeenpwned.com/api/v3/breaches";
const GH_SEARCH      = "https://api.github.com/search/code";
const LS_KEY         = "breachscope_last";

async function corsGet(url, timeout = 14000) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeout);
  const proxies = [
    () => fetch(`https://api.allorigins.win/get?url=${encodeURIComponent(url)}`, { signal: ctrl.signal })
      .then(r => r.json()).then(d => {
        const raw = d.contents || d.body || "[]";
        return typeof raw === "string" ? raw : JSON.stringify(raw);
      }),
    () => fetch(`https://corsproxy.io/?${encodeURIComponent(url)}`, { signal: ctrl.signal })
      .then(r => r.text()),
  ];
  for (const fn of proxies) {
    try { const text = await fn(); clearTimeout(t); return text; } catch {}
  }
  clearTimeout(t);
  throw new Error("Todos los proxies CORS fallaron");
}

const DATA_CLASS_COLOR = {
  "Passwords":              "#ff2d55",
  "Email addresses":        "#0a84ff",
  "Usernames":              "#bf5af2",
  "IP addresses":           "#ff6b35",
  "Phone numbers":          "#ffd60a",
  "Physical addresses":     "#32d74b",
  "Credit cards":           "#ff2d55",
  "Social media profiles":  "#0a84ff",
  "Geographic locations":   "#32d74b",
  "Names":                  "#8e8e93",
  "Dates of birth":         "#64d2ff",
  "Government issued IDs":  "#ff2d55",
};
const dcColor = dc => DATA_CLASS_COLOR[dc] || "#8e8e93";

function fmt(n) {
  if (n >= 1e9) return `${(n / 1e9).toFixed(2)}B`;
  if (n >= 1e6) return `${(n / 1e6).toFixed(1)}M`;
  if (n >= 1e3) return `${(n / 1e3).toFixed(1)}K`;
  return String(n);
}

function severity(b) {
  if (b.IsSensitive) return { label: "SENSITIVE", c: "#ff2d55" };
  if (b.PwnCount > 10e6) return { label: "MASSIVE", c: "#ff6b35" };
  if (b.PwnCount > 1e6)  return { label: "LARGE", c: "#ffd60a" };
  return { label: "BREACH", c: "#8e8e93" };
}

// ─── BreachCard ──────────────────────────────────────────────────────────────
function BreachCard({ b, selected, onClick }) {
  const sev = severity(b);
  const isNew = b._isNew;
  return (
    <div onClick={onClick} style={{
      background: selected ? "#0e1424" : "#080c14",
      border: `1px solid ${selected ? "#0a84ff44" : isNew ? "#32d74b33" : "#12182a"}`,
      borderRadius: 8, padding: "10px 12px", cursor: "pointer", transition: "all .1s",
    }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 8 }}>
        <div style={{ flex: 1, minWidth: 0 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
            <span style={{ fontSize: 12, fontWeight: 800, color: selected ? "#0a84ff" : "#e5e5e7", fontFamily: "'Orbitron'" }}>{b.Title}</span>
            {isNew && <span style={{ fontSize: 6, padding: "1px 5px", borderRadius: 3, background: "#32d74b18", color: "#32d74b", fontWeight: 700, letterSpacing: 1 }}>NEW</span>}
            <span style={{ fontSize: 6, padding: "1px 5px", borderRadius: 3, background: `${sev.c}15`, color: sev.c, fontWeight: 700, letterSpacing: 1 }}>{sev.label}</span>
            {b.IsVerified && <span style={{ fontSize: 6, padding: "1px 5px", borderRadius: 3, background: "#32d74b10", color: "#32d74b", fontWeight: 700 }}>✓ VERIFIED</span>}
          </div>
          <div style={{ fontSize: 8, color: "#4a5568", marginTop: 2 }}>{b.Domain || "no domain"} · {b.BreachDate}</div>
        </div>
        <div style={{ textAlign: "right", flexShrink: 0 }}>
          <div style={{ fontSize: 14, fontWeight: 900, color: sev.c, fontFamily: "'Orbitron'" }}>{fmt(b.PwnCount)}</div>
          <div style={{ fontSize: 6, color: "#3a4555", letterSpacing: 1 }}>RECORDS</div>
        </div>
      </div>
      <div style={{ display: "flex", gap: 3, flexWrap: "wrap", marginTop: 7 }}>
        {b.DataClasses.slice(0, 5).map(dc => (
          <span key={dc} style={{ fontSize: 6, padding: "1px 5px", borderRadius: 3, background: `${dcColor(dc)}12`, color: dcColor(dc), border: `1px solid ${dcColor(dc)}20` }}>{dc}</span>
        ))}
        {b.DataClasses.length > 5 && <span style={{ fontSize: 6, color: "#3a4555" }}>+{b.DataClasses.length - 5}</span>}
      </div>
      <div style={{ marginTop: 6, display: "flex", justifyContent: "flex-end" }}>
        <BoardButton
          item={{
            value: b.Name,
            type: "finding",
            addedFrom: "breachscope",
            detail: `Breach: ${b.Name} — ${(b.DataClasses || []).slice(0, 3).join(", ")}`,
            url: b.Domain ? `https://${b.Domain}` : "",
            severity: "high",
          }}
          type="finding"
        />
      </div>
    </div>
  );
}

// ─── DetailPanel ─────────────────────────────────────────────────────────────
function DetailPanel({ b, onClose }) {
  if (!b) return null;
  const sev = severity(b);
  return (
    <aside style={{ width: 300, flexShrink: 0, background: "#080c14", borderLeft: "1px solid #12182a", overflowY: "auto" }}>
      <div style={{ padding: "12px 14px", borderBottom: "1px solid #12182a", position: "relative" }}>
        <button onClick={onClose} style={{ position: "absolute", right: 10, top: 10, background: "transparent", border: "none", color: "#4a5568", fontSize: 14, cursor: "pointer" }}>✕</button>
        <div style={{ fontSize: 7, color: "#3a4555", letterSpacing: 2 }}>BREACH DETAIL</div>
        <div style={{ fontSize: 16, fontWeight: 800, color: "#e5e5e7", fontFamily: "'Orbitron'", marginTop: 4, paddingRight: 24 }}>{b.Title}</div>
        {b.Domain && <div style={{ fontSize: 9, color: "#4a5568", marginTop: 2 }}>{b.Domain}</div>}
      </div>

      <div style={{ padding: "10px 14px", display: "grid", gridTemplateColumns: "1fr 1fr", gap: 4 }}>
        {[
          { l: "RECORDS",  v: fmt(b.PwnCount), c: sev.c },
          { l: "FECHA",    v: b.BreachDate,    c: "#e5e5e7" },
          { l: "AÑADIDO",  v: b.AddedDate?.slice(0,10), c: "#8e8e93" },
          { l: "SEVERITY", v: sev.label,       c: sev.c },
        ].map(f => (
          <div key={f.l} style={{ background: "#060810", borderRadius: 5, padding: "6px 8px" }}>
            <div style={{ fontSize: 6, color: "#3a4555", letterSpacing: 1 }}>{f.l}</div>
            <div style={{ fontSize: 10, fontWeight: 700, color: f.c, marginTop: 2 }}>{f.v}</div>
          </div>
        ))}
      </div>

      <div style={{ padding: "0 14px 8px" }}>
        <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
          {[
            { l: "Verified",   v: b.IsVerified,   on: "#32d74b" },
            { l: "Sensitive",  v: b.IsSensitive,  on: "#ff2d55" },
            { l: "Fabricated", v: b.IsFabricated, on: "#ffd60a" },
            { l: "Spam List",  v: b.IsSpamList,   on: "#ff6b35" },
            { l: "Malware",    v: b.IsMalware,    on: "#ff2d55" },
          ].map(f => (
            <span key={f.l} style={{ fontSize: 6, padding: "2px 6px", borderRadius: 3, background: f.v ? `${f.on}15` : "#0e1424", color: f.v ? f.on : "#3a4555", border: `1px solid ${f.v ? f.on + "30" : "#1a2540"}`, fontWeight: 700 }}>
              {f.v ? "✓" : "✗"} {f.l}
            </span>
          ))}
        </div>
      </div>

      <div style={{ padding: "0 14px 10px" }}>
        <div style={{ fontSize: 7, color: "#3a4555", letterSpacing: 1, marginBottom: 6 }}>DATOS EXPUESTOS ({b.DataClasses.length})</div>
        <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
          {b.DataClasses.map(dc => (
            <div key={dc} style={{ display: "flex", alignItems: "center", gap: 6, padding: "4px 6px", background: `${dcColor(dc)}08`, borderRadius: 4, border: `1px solid ${dcColor(dc)}20` }}>
              <span style={{ width: 5, height: 5, borderRadius: "50%", background: dcColor(dc), flexShrink: 0 }} />
              <span style={{ fontSize: 9, color: dcColor(dc) }}>{dc}</span>
            </div>
          ))}
        </div>
      </div>

      {b.Description && (
        <div style={{ padding: "0 14px 14px" }}>
          <div style={{ fontSize: 7, color: "#3a4555", letterSpacing: 1, marginBottom: 5 }}>DESCRIPCIÓN</div>
          <div style={{ fontSize: 9, color: "#8e8e93", lineHeight: 1.7 }}
            dangerouslySetInnerHTML={{ __html: b.Description.replace(/<[^>]+>/g, " ").slice(0, 600) + (b.Description.length > 600 ? "…" : "") }} />
        </div>
      )}
    </aside>
  );
}

// ─── Main Component ───────────────────────────────────────────────────────────
export default function BreachScope({ onBack }) {
  const [breaches, setBreaches]     = useState([]);
  const [loading, setLoading]       = useState(false);
  const [error, setError]           = useState(null);
  const [search, setSearch]         = useState("");
  const [dcFilter, setDcFilter]     = useState("all");
  const [sort, setSort]             = useState("date");
  const [selected, setSelected]     = useState(null);
  const [tab, setTab]               = useState("breaches");
  const [newCount, setNewCount]     = useState(0);
  const [lastLoad, setLastLoad]     = useState(null);

  // GitHub search state
  const [ghQuery, setGhQuery]       = useState("");
  const [ghResults, setGhResults]   = useState(null);
  const [ghLoading, setGhLoading]   = useState(false);
  const [ghError, setGhError]       = useState(null);

  // Target lookup state
  const [lookupTarget, setLookupTarget] = useState("");
  const [lookupResults, setLookupResults] = useState(null);
  const [lookupLoading, setLookupLoading] = useState(false);

  const loadBreaches = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const text = await corsGet(HIBP_BREACHES);
      const data = JSON.parse(text);
      if (!Array.isArray(data)) throw new Error("Respuesta inesperada de HIBP");

      const stored = localStorage.getItem(LS_KEY);
      const prev = stored ? JSON.parse(stored) : null;
      const prevNames = new Set(prev?.names || []);

      const enriched = data.map(b => ({ ...b, _isNew: prev ? !prevNames.has(b.Name) : false }));
      setNewCount(prev ? enriched.filter(b => b._isNew).length : 0);

      localStorage.setItem(LS_KEY, JSON.stringify({
        names: data.map(b => b.Name),
        ts: Date.now(), count: data.length,
      }));

      setBreaches(enriched);
      setLastLoad(new Date());
    } catch (e) {
      setError(e.message);
    }
    setLoading(false);
  }, []);

  useEffect(() => { loadBreaches(); }, [loadBreaches]);

  const searchGH = useCallback(async () => {
    if (!ghQuery.trim() || ghLoading) return;
    setGhLoading(true);
    setGhError(null);
    setGhResults(null);
    try {
      const url = `${GH_SEARCH}?q=${encodeURIComponent(ghQuery)}+in:file&per_page=30&sort=indexed`;
      const r = await fetch(url, { headers: { Accept: "application/vnd.github.v3+json" } });
      if (r.status === 403) throw new Error("Rate limit alcanzado — espera 1 minuto (10 req/min sin token)");
      if (!r.ok) throw new Error(`GitHub API: HTTP ${r.status}`);
      const data = await r.json();
      setGhResults(data);
    } catch (e) {
      setGhError(e.message);
    }
    setGhLoading(false);
  }, [ghQuery, ghLoading]);

  const runLookup = useCallback(async () => {
    const t = lookupTarget.trim();
    if (!t || lookupLoading) return;
    setLookupLoading(true);
    setLookupResults(null);

    const results = { target: t, sources: [] };

    // 1. Filter loaded HIBP breaches by domain (if target looks like domain/email)
    const domain = t.includes("@") ? t.split("@")[1] : t.replace(/^https?:\/\//, "").split("/")[0];
    const matched = breaches.filter(b =>
      (b.Domain || "").toLowerCase().includes(domain.toLowerCase()) ||
      b.Title.toLowerCase().includes(t.toLowerCase())
    );
    if (matched.length > 0) results.sources.push({ name: "HIBP Database", color: "#ff2d55", items: matched.map(b => ({ label: b.Title, sub: `${fmt(b.PwnCount)} records · ${b.BreachDate}`, tags: b.DataClasses.slice(0, 3), url: `https://haveibeenpwned.com/PwnedWebsites#${b.Name}` })) });

    // 2. LeakCheck public API
    try {
      const text = await corsGet(`https://leakcheck.io/api/public?check=${encodeURIComponent(t)}`, 10000);
      const data = JSON.parse(text);
      if (data.success && data.found > 0) {
        results.sources.push({ name: "LeakCheck.io", color: "#ff6b35", items: [{ label: `${data.found} fuentes con "${t}"`, sub: "Datos en bases de filtraciones", tags: [] }] });
      }
    } catch {}

    // 3. GitHub dork links
    const ghDorks = [
      { label: `GitHub: "${t}"`,                 url: `https://github.com/search?q="${encodeURIComponent(t)}"&type=code` },
      { label: `Pastebin: "${t}"`,               url: `https://www.google.com/search?q=site:pastebin.com+"${encodeURIComponent(t)}"` },
      { label: `Google: "${t}" filetype:sql`,    url: `https://www.google.com/search?q="${encodeURIComponent(t)}"+filetype:sql` },
      { label: `Google: "${t}" filetype:csv`,    url: `https://www.google.com/search?q="${encodeURIComponent(t)}"+filetype:csv` },
    ];
    results.sources.push({ name: "Dorks Rápidos", color: "#ffd60a", items: ghDorks.map(d => ({ label: d.label, sub: "", tags: [], url: d.url, external: true })) });

    setLookupResults(results);
    setLookupLoading(false);
  }, [lookupTarget, lookupLoading, breaches]);

  const allDC = useMemo(() => {
    const s = new Set();
    breaches.forEach(b => b.DataClasses.forEach(dc => s.add(dc)));
    return Array.from(s).sort();
  }, [breaches]);

  const filtered = useMemo(() => {
    let list = breaches;
    if (dcFilter !== "all") list = list.filter(b => b.DataClasses.includes(dcFilter));
    if (search.trim()) {
      const q = search.trim().toLowerCase();
      list = list.filter(b =>
        b.Title.toLowerCase().includes(q) ||
        (b.Domain || "").toLowerCase().includes(q) ||
        b.DataClasses.some(dc => dc.toLowerCase().includes(q))
      );
    }
    if (sort === "date")    list = [...list].sort((a, b) => b.BreachDate.localeCompare(a.BreachDate));
    if (sort === "records") list = [...list].sort((a, b) => b.PwnCount - a.PwnCount);
    if (sort === "added")   list = [...list].sort((a, b) => (b.AddedDate || "").localeCompare(a.AddedDate || ""));
    if (sort === "name")    list = [...list].sort((a, b) => a.Title.localeCompare(b.Title));
    return list;
  }, [breaches, search, dcFilter, sort]);

  const stats = useMemo(() => ({
    total:   breaches.length,
    records: breaches.reduce((s, b) => s + b.PwnCount, 0),
    verified: breaches.filter(b => b.IsVerified).length,
    sensitive: breaches.filter(b => b.IsSensitive).length,
  }), [breaches]);

  const selBreach = selected ? breaches.find(b => b.Name === selected) : null;

  return (
    <div style={{ background: "#060810", minHeight: "100vh", display: "flex", flexDirection: "column", fontFamily: "'IBM Plex Mono','JetBrains Mono',monospace", color: "#e5e5e7" }}>
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;600;700&family=Orbitron:wght@700;800;900&display=swap');
        *{box-sizing:border-box;margin:0;padding:0}
        ::-webkit-scrollbar{width:3px;height:3px}::-webkit-scrollbar-track{background:#060810}::-webkit-scrollbar-thumb{background:#1a2235;border-radius:2px}
        button{font-family:inherit;cursor:pointer;transition:all .12s}
        @keyframes blink{0%,100%{opacity:1}50%{opacity:.3}}
        @keyframes fadeIn{from{opacity:0;transform:translateY(4px)}to{opacity:1;transform:none}}
      `}</style>

      {/* Header */}
      <header style={{ background: "#080c14", borderBottom: "1px solid #12182a", padding: "8px 16px", display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          {onBack && (
            <button onClick={onBack} style={{ background: "transparent", border: "1px solid #1a2540", borderRadius: 6, padding: "4px 10px", color: "#4a5568", fontSize: 9, fontWeight: 600, letterSpacing: 1 }}>
              ← HUB
            </button>
          )}
          <div style={{ width: 28, height: 28, borderRadius: 6, background: "#ff2d5518", border: "1px solid #ff2d5533", display: "flex", alignItems: "center", justifyContent: "center", fontSize: 14 }}>💧</div>
          <h1 style={{ fontFamily: "'Orbitron'", fontSize: 16, fontWeight: 900, color: "#e5e5e7", letterSpacing: 3, margin: 0 }}>
            BREACH<span style={{ color: "#ff2d55" }}>SCOPE</span>
          </h1>
          <span style={{ fontSize: 7, color: "#ff2d55", background: "#ff2d5515", padding: "2px 6px", borderRadius: 3, letterSpacing: 1, fontWeight: 600 }}>v1.0</span>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          {newCount > 0 && (
            <span style={{ fontSize: 8, padding: "3px 8px", borderRadius: 5, background: "#32d74b18", color: "#32d74b", border: "1px solid #32d74b33", fontWeight: 700 }}>
              +{newCount} NEW
            </span>
          )}
          {lastLoad && <span style={{ fontSize: 8, color: "#3a4555" }}>Actualizado {lastLoad.toLocaleTimeString()}</span>}
          <button onClick={loadBreaches} disabled={loading}
            style={{ padding: "5px 12px", background: loading ? "#1a2540" : "#ff2d5512", border: "1px solid #ff2d5533", borderRadius: 7, color: loading ? "#4a5568" : "#ff2d55", fontSize: 9, fontWeight: 700, letterSpacing: 1 }}>
            {loading ? "◌" : "↺"} SYNC
          </button>
        </div>
      </header>

      {/* Stats bar */}
      {breaches.length > 0 && (
        <div style={{ background: "#04060c", borderBottom: "1px solid #0e1424", padding: "6px 16px", display: "flex", gap: 24, alignItems: "center" }}>
          {[
            { l: "BRECHAS CONOCIDAS", v: stats.total.toLocaleString(),           c: "#ff2d55" },
            { l: "REGISTROS EXPUESTOS", v: fmt(stats.records),                   c: "#ff6b35" },
            { l: "VERIFICADAS",         v: stats.verified.toLocaleString(),      c: "#32d74b" },
            { l: "SENSIBLES",           v: stats.sensitive.toLocaleString(),     c: "#ffd60a" },
            { l: "FILTRADAS",           v: filtered.length.toLocaleString(),     c: "#0a84ff" },
          ].map(s => (
            <div key={s.l}>
              <span style={{ fontSize: 14, fontWeight: 900, color: s.c, fontFamily: "'Orbitron'" }}>{s.v}</span>
              <span style={{ fontSize: 7, color: "#3a4555", marginLeft: 6, letterSpacing: 1 }}>{s.l}</span>
            </div>
          ))}
        </div>
      )}

      <div style={{ flex: 1, display: "flex", overflow: "hidden" }}>

        {/* Left sidebar */}
        <aside style={{ width: 280, background: "#080c14", borderRight: "1px solid #12182a", display: "flex", flexDirection: "column", flexShrink: 0, overflowY: "auto" }}>
          {/* Tabs */}
          <div style={{ display: "flex", borderBottom: "1px solid #0e1424" }}>
            {[{ id: "breaches", l: "Brechas" }, { id: "lookup", l: "Target" }, { id: "github", l: "GitHub" }].map(t => (
              <button key={t.id} onClick={() => setTab(t.id)}
                style={{ flex: 1, padding: "8px 0", background: "transparent", border: "none", borderBottom: tab === t.id ? "2px solid #ff2d55" : "2px solid transparent", color: tab === t.id ? "#e5e5e7" : "#4a5568", fontSize: 9, fontWeight: 600, letterSpacing: 0.5 }}>
                {t.l}
              </button>
            ))}
          </div>

          {tab === "breaches" && (
            <div style={{ padding: 10, display: "flex", flexDirection: "column", gap: 8 }}>
              <input value={search} onChange={e => setSearch(e.target.value)}
                placeholder="Buscar empresa, dominio, tipo de dato..."
                style={{ width: "100%", background: "#060810", border: "1px solid #1a2540", borderRadius: 6, padding: "7px 9px", color: "#e5e5e7", fontSize: 10, fontFamily: "monospace" }} />

              <div>
                <div style={{ fontSize: 7, color: "#3a4555", letterSpacing: 1, marginBottom: 4 }}>ORDENAR</div>
                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 3 }}>
                  {[["date","Más reciente"], ["added","Recién añadido"], ["records","Más registros"], ["name","Nombre"]].map(([v, l]) => (
                    <button key={v} onClick={() => setSort(v)}
                      style={{ padding: "4px 0", background: sort === v ? "#ff2d5515" : "transparent", border: `1px solid ${sort === v ? "#ff2d5544" : "#1a2540"}`, borderRadius: 5, color: sort === v ? "#ff2d55" : "#4a5568", fontSize: 8, fontWeight: 600 }}>
                      {l}
                    </button>
                  ))}
                </div>
              </div>

              <div>
                <div style={{ fontSize: 7, color: "#3a4555", letterSpacing: 1, marginBottom: 4 }}>FILTRAR POR DATO</div>
                <select value={dcFilter} onChange={e => setDcFilter(e.target.value)}
                  style={{ width: "100%", background: "#060810", border: "1px solid #1a2540", borderRadius: 6, padding: "6px 8px", color: "#e5e5e7", fontSize: 10, fontFamily: "monospace" }}>
                  <option value="all">Todos los tipos</option>
                  {allDC.map(dc => <option key={dc} value={dc}>{dc}</option>)}
                </select>
              </div>

              {newCount > 0 && (
                <div style={{ background: "#32d74b08", border: "1px solid #32d74b22", borderRadius: 6, padding: "8px 10px" }}>
                  <div style={{ fontSize: 9, color: "#32d74b", fontWeight: 700 }}>+{newCount} brechas nuevas</div>
                  <div style={{ fontSize: 8, color: "#4a5568", marginTop: 2 }}>Desde tu última visita</div>
                </div>
              )}

              <div style={{ background: "#04060c", border: "1px solid #0e1424", borderRadius: 6, padding: "8px 10px" }}>
                <div style={{ fontSize: 7, color: "#3a4555", letterSpacing: 1, marginBottom: 6 }}>TOP DATA CLASSES EXPUESTOS</div>
                {["Passwords","Email addresses","Usernames","IP addresses","Phone numbers"].map(dc => {
                  const count = breaches.filter(b => b.DataClasses.includes(dc)).length;
                  const pct = Math.round((count / (stats.total || 1)) * 100);
                  return (
                    <div key={dc} style={{ marginBottom: 5, cursor: "pointer" }} onClick={() => setDcFilter(dc === dcFilter ? "all" : dc)}>
                      <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 2 }}>
                        <span style={{ fontSize: 7, color: dcColor(dc) }}>{dc}</span>
                        <span style={{ fontSize: 7, color: "#4a5568" }}>{count} ({pct}%)</span>
                      </div>
                      <div style={{ height: 3, background: "#0e1424", borderRadius: 2, overflow: "hidden" }}>
                        <div style={{ width: `${pct}%`, height: "100%", background: dcColor(dc), borderRadius: 2 }} />
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {tab === "lookup" && (
            <div style={{ padding: 10, display: "flex", flexDirection: "column", gap: 8 }}>
              <div style={{ fontSize: 8, color: "#4a5568", lineHeight: 1.6 }}>
                Email, dominio, username o IP. Busca en HIBP + LeakCheck + dorks automáticos.
              </div>
              <input value={lookupTarget} onChange={e => setLookupTarget(e.target.value)}
                onKeyDown={e => e.key === "Enter" && runLookup()}
                placeholder="victim@email.com · domain.com · username"
                style={{ width: "100%", background: "#060810", border: "1px solid #1a2540", borderRadius: 6, padding: "7px 9px", color: "#e5e5e7", fontSize: 10, fontFamily: "monospace" }} />
              <div style={{ display: "flex", flexWrap: "wrap", gap: 3 }}>
                {["Email", "Dominio", "Usuario", "Teléfono"].map(t => (
                  <span key={t} style={{ fontSize: 7, padding: "2px 6px", background: "#060810", border: "1px solid #1a2540", borderRadius: 3, color: "#3a4555" }}>{t}</span>
                ))}
              </div>
              <button onClick={runLookup} disabled={lookupLoading || !lookupTarget.trim()}
                style={{ padding: "8px 0", background: lookupLoading ? "#1a2540" : "#ff2d5512", border: "1px solid #ff2d5533", borderRadius: 7, color: lookupLoading ? "#4a5568" : "#ff2d55", fontSize: 9, fontWeight: 700 }}>
                {lookupLoading ? "◌ Buscando..." : "⚡ LOOKUP"}
              </button>
              {breaches.length === 0 && <div style={{ fontSize: 8, color: "#ffd60a", background: "#ffd60a08", border: "1px solid #ffd60a20", borderRadius: 5, padding: "6px 8px" }}>Carga las brechas primero (tab Brechas → SYNC)</div>}
            </div>
          )}

          {tab === "github" && (
            <div style={{ padding: 10, display: "flex", flexDirection: "column", gap: 8 }}>
              <div style={{ fontSize: 8, color: "#4a5568", lineHeight: 1.6 }}>
                Busca código expuesto en repos públicos. Sin token: 10 req/min.
              </div>
              <input value={ghQuery} onChange={e => setGhQuery(e.target.value)}
                onKeyDown={e => e.key === "Enter" && searchGH()}
                placeholder='email@domain.com  ·  API_KEY  ·  password='
                style={{ width: "100%", background: "#060810", border: "1px solid #1a2540", borderRadius: 6, padding: "7px 9px", color: "#e5e5e7", fontSize: 10, fontFamily: "monospace" }} />
              <div style={{ display: "flex", flexWrap: "wrap", gap: 3 }}>
                {[".env", "password=", "api_key=", "secret_key=", "AWS_SECRET", "PRIVATE KEY"].map(q => (
                  <button key={q} onClick={() => setGhQuery(q)}
                    style={{ fontSize: 7, padding: "2px 6px", background: "#060810", border: "1px solid #1a2540", borderRadius: 4, color: "#4a5568" }}>
                    {q}
                  </button>
                ))}
              </div>
              <button onClick={searchGH} disabled={ghLoading || !ghQuery.trim()}
                style={{ padding: "8px 0", background: ghLoading ? "#1a2540" : "#ff2d5512", border: "1px solid #ff2d5533", borderRadius: 7, color: ghLoading ? "#4a5568" : "#ff2d55", fontSize: 9, fontWeight: 700 }}>
                {ghLoading ? "◌ Buscando..." : "⚡ BUSCAR EN GITHUB"}
              </button>
              {ghError && <div style={{ fontSize: 8, color: "#ff2d55", background: "#ff2d5508", border: "1px solid #ff2d5520", borderRadius: 5, padding: "6px 8px" }}>{ghError}</div>}
            </div>
          )}
        </aside>

        {/* Main content */}
        <main style={{ flex: 1, display: "flex", overflow: "hidden" }}>
          <div style={{ flex: 1, overflowY: "auto", padding: 12 }}>

            {loading && (
              <div style={{ display: "flex", alignItems: "center", justifyContent: "center", flexDirection: "column", gap: 12, padding: 60 }}>
                <div style={{ fontSize: 40 }}>💧</div>
                <div style={{ fontSize: 11, color: "#4a5568", letterSpacing: 2 }}>CARGANDO BRECHAS...</div>
                <div style={{ fontSize: 9, color: "#3a4555" }}>Consultando HIBP API</div>
              </div>
            )}

            {error && !loading && (
              <div style={{ background: "#ff2d5508", border: "1px solid #ff2d5530", borderRadius: 10, padding: 20, textAlign: "center" }}>
                <div style={{ fontSize: 9, color: "#ff2d55", marginBottom: 6 }}>Error cargando brechas: {error}</div>
                <div style={{ fontSize: 8, color: "#4a5568", marginBottom: 12 }}>
                  HIBP puede requerir un API key para ciertos endpoints. El listado público de brechas está disponible sin key.
                </div>
                <button onClick={loadBreaches}
                  style={{ padding: "6px 14px", background: "#ff2d5512", border: "1px solid #ff2d5533", borderRadius: 6, color: "#ff2d55", fontSize: 9, fontWeight: 700 }}>
                  Reintentar
                </button>
              </div>
            )}

            {/* Target Lookup results */}
            {tab === "lookup" && lookupResults && (
              <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                  <span style={{ fontSize: 9, color: "#ff2d55", fontWeight: 700, letterSpacing: 1 }}>RESULTADOS PARA</span>
                  <span style={{ fontSize: 10, color: "#e5e5e7", fontFamily: "monospace", fontWeight: 700 }}>{lookupResults.target}</span>
                </div>
                {lookupResults.sources.map((src, si) => (
                  <div key={si} style={{ background: "#0a0e18", border: `1px solid ${src.color}22`, borderRadius: 10, overflow: "hidden" }}>
                    <div style={{ padding: "8px 12px", borderBottom: "1px solid #0e1424", display: "flex", alignItems: "center", gap: 8 }}>
                      <span style={{ fontSize: 9, color: src.color, fontWeight: 700, letterSpacing: 1 }}>{src.name}</span>
                      <span style={{ fontSize: 8, padding: "1px 6px", borderRadius: 3, background: `${src.color}15`, color: src.color }}>{src.items.length}</span>
                    </div>
                    <div style={{ display: "flex", flexDirection: "column" }}>
                      {src.items.map((item, ii) => (
                        <div key={ii} style={{ padding: "8px 12px", borderBottom: "1px solid #0a0e18", display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                          <div style={{ flex: 1, minWidth: 0 }}>
                            <div style={{ fontSize: 10, color: "#e5e5e7", fontWeight: 600 }}>{item.label}</div>
                            {item.sub && <div style={{ fontSize: 8, color: "#4a5568", marginTop: 2 }}>{item.sub}</div>}
                            {item.tags?.length > 0 && (
                              <div style={{ display: "flex", gap: 3, marginTop: 4, flexWrap: "wrap" }}>
                                {item.tags.map(t => <span key={t} style={{ fontSize: 6, padding: "1px 5px", borderRadius: 3, background: `${dcColor(t)}12`, color: dcColor(t) }}>{t}</span>)}
                              </div>
                            )}
                          </div>
                          {item.url && (
                            <a href={item.url} target="_blank" rel="noopener noreferrer"
                              style={{ fontSize: 8, padding: "3px 8px", borderRadius: 5, background: `${src.color}10`, color: src.color, border: `1px solid ${src.color}30`, textDecoration: "none", fontWeight: 700, flexShrink: 0 }}>
                              {item.external ? "→ ABRIR" : "→ VER"}
                            </a>
                          )}
                        </div>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            )}

            {tab === "lookup" && !lookupResults && !lookupLoading && (
              <div style={{ display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", gap: 12, padding: 60, color: "#2a3345" }}>
                <div style={{ fontSize: 40 }}>🎯</div>
                <div style={{ fontSize: 12, letterSpacing: 2 }}>TARGET LOOKUP</div>
                <div style={{ fontSize: 9, color: "#1a2235", textAlign: "center", maxWidth: 320, lineHeight: 1.8 }}>
                  Ingresa un email, dominio, usuario o IP para cruzarlo contra HIBP, LeakCheck y generar dorks automáticos.
                </div>
              </div>
            )}

            {/* Breaches tab */}
            {tab === "breaches" && !loading && breaches.length > 0 && (
              <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                {filtered.length === 0 && (
                  <div style={{ padding: 40, textAlign: "center", color: "#3a4555", fontSize: 10 }}>
                    Sin resultados para "{search}"
                  </div>
                )}
                {filtered.map(b => (
                  <BreachCard key={b.Name} b={b}
                    selected={selected === b.Name}
                    onClick={() => setSelected(selected === b.Name ? null : b.Name)} />
                ))}
              </div>
            )}

            {/* GitHub tab */}
            {tab === "github" && (
              <div>
                {!ghResults && !ghLoading && (
                  <div style={{ display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", gap: 12, padding: 60, color: "#2a3345" }}>
                    <div style={{ fontSize: 40 }}>🔍</div>
                    <div style={{ fontSize: 12, letterSpacing: 2 }}>BUSCA SECRETOS EXPUESTOS</div>
                    <div style={{ fontSize: 9, color: "#1a2235", textAlign: "center", maxWidth: 320, lineHeight: 1.8 }}>
                      Usa el panel izquierdo para buscar claves API, contraseñas, emails o patrones en repositorios públicos de GitHub.
                    </div>
                  </div>
                )}
                {ghResults && (
                  <div>
                    <div style={{ display: "flex", gap: 10, marginBottom: 10, alignItems: "center" }}>
                      <span style={{ fontSize: 9, color: "#4a5568" }}>
                        {ghResults.total_count.toLocaleString()} resultados · mostrando {ghResults.items?.length || 0}
                      </span>
                      {ghResults.incomplete_results && <span style={{ fontSize: 7, color: "#ffd60a", background: "#ffd60a10", padding: "1px 5px", borderRadius: 3 }}>INCOMPLETO</span>}
                    </div>
                    <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
                      {(ghResults.items || []).map(item => (
                        <div key={item.html_url} style={{ background: "#0a0e18", border: "1px solid #12182a", borderRadius: 8, padding: "10px 12px" }}>
                          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 8 }}>
                            <div style={{ flex: 1, minWidth: 0 }}>
                              <a href={item.html_url} target="_blank" rel="noopener noreferrer"
                                style={{ fontSize: 10, color: "#ff2d55", textDecoration: "none", fontWeight: 700, wordBreak: "break-all" }}>
                                {item.repository?.full_name}/{item.name}
                              </a>
                              <div style={{ fontSize: 8, color: "#4a5568", marginTop: 2 }}>{item.path}</div>
                            </div>
                            <div style={{ display: "flex", gap: 4, flexShrink: 0 }}>
                              <span style={{ fontSize: 7, padding: "1px 5px", borderRadius: 3, background: "#0a84ff10", color: "#0a84ff" }}>
                                ★ {item.repository?.stargazers_count || 0}
                              </span>
                              <a href={item.html_url} target="_blank" rel="noopener noreferrer"
                                style={{ fontSize: 7, padding: "1px 7px", borderRadius: 3, background: "#ff2d5512", color: "#ff2d55", border: "1px solid #ff2d5530", textDecoration: "none", fontWeight: 700 }}>
                                VER
                              </a>
                            </div>
                          </div>
                          {item.repository?.description && (
                            <div style={{ fontSize: 8, color: "#3a4555", marginTop: 4 }}>{item.repository.description.slice(0, 100)}</div>
                          )}
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Detail panel */}
          {selBreach && <DetailPanel b={selBreach} onClose={() => setSelected(null)} />}
        </main>
      </div>
    </div>
  );
}
