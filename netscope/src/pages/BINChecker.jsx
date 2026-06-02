import { useState, useEffect, useMemo, useCallback } from "react";

const SCHEME_COLOR = { visa: "#1a1f71", mastercard: "#eb001b", amex: "#007bc1", discover: "#ff6600", unionpay: "#de0000", maestro: "#6f2c91", jcb: "#003087", unknown: "#4a5568" };
const TYPE_COLOR   = { credit: "#32d74b", debit: "#0a84ff", prepaid: "#ffd60a", unknown: "#8e8e93" };
const schemeIcon   = s => ({ visa: "Visa", mastercard: "MC", amex: "Amex", discover: "Disc", unionpay: "UP", maestro: "Mae", jcb: "JCB" }[s] || s?.toUpperCase() || "?");

function flag(cc) {
  if (!cc || cc.length !== 2) return "";
  const offset = 127397;
  return String.fromCodePoint(...[...cc.toUpperCase()].map(c => c.charCodeAt(0) + offset));
}

function luhn(num) {
  const s = num.replace(/\D/g, "");
  let sum = 0;
  for (let i = 0; i < s.length; i++) {
    let d = parseInt(s[s.length - 1 - i]);
    if (i % 2 === 1) { d *= 2; if (d > 9) d -= 9; }
    sum += d;
  }
  return sum % 10 === 0;
}

function BINCard({ bin, full }) {
  const sColor = SCHEME_COLOR[bin.scheme] || SCHEME_COLOR.unknown;
  const tColor = TYPE_COLOR[bin.prepaid ? "prepaid" : bin.type] || TYPE_COLOR.unknown;
  const typeLabel = bin.prepaid ? "PREPAID" : (bin.type || "unknown").toUpperCase();
  return (
    <div style={{ background: "#0a0e18", border: "1px solid #12182a", borderRadius: 10, padding: "12px 14px", animation: "fadeIn .12s ease" }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 10 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 10, flex: 1, minWidth: 0 }}>
          <div style={{ width: 42, height: 28, borderRadius: 5, background: `${sColor}22`, border: `1px solid ${sColor}44`, display: "flex", alignItems: "center", justifyContent: "center" }}>
            <span style={{ fontSize: 9, fontWeight: 900, color: sColor, letterSpacing: 0.5 }}>{schemeIcon(bin.scheme)}</span>
          </div>
          <div style={{ flex: 1, minWidth: 0 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
              <span style={{ fontSize: 12, fontWeight: 800, color: "#e5e5e7", fontFamily: "'Orbitron'" }}>{bin.bin}</span>
              <span style={{ fontSize: 6, padding: "1px 5px", borderRadius: 3, background: `${tColor}18`, color: tColor, fontWeight: 700, letterSpacing: 1 }}>{typeLabel}</span>
              {bin.prepaid && <span style={{ fontSize: 6, padding: "1px 5px", borderRadius: 3, background: "#ffd60a15", color: "#ffd60a", fontWeight: 700 }}>PREPAID</span>}
            </div>
            <div style={{ fontSize: 9, color: "#8e8e93", marginTop: 2 }}>
              {flag(bin.country)} {bin.bank || "Banco desconocido"}{bin.city ? ` · ${bin.city}` : ""}
            </div>
          </div>
        </div>
        <div style={{ textAlign: "right", flexShrink: 0 }}>
          <div style={{ fontSize: 10, color: "#4a5568" }}>{bin.country}</div>
          <div style={{ fontSize: 8, color: "#3a4555" }}>{bin.len || 16} dígitos</div>
        </div>
      </div>
      {full && bin.phone && (
        <div style={{ marginTop: 8, paddingTop: 8, borderTop: "1px solid #0e1424", fontSize: 8, color: "#4a5568" }}>
          Tel banco: {bin.phone}
        </div>
      )}
    </div>
  );
}

// ─── Main Component ───────────────────────────────────────────────────────────
export default function BINChecker({ onBack }) {
  const [db, setDb]           = useState([]);
  const [gateways, setGw]     = useState([]);
  const [loadErr, setLoadErr] = useState(null);
  const [query, setQuery]     = useState("");
  const [tab, setTab]         = useState("lookup");
  const [batch, setBatch]     = useState("");
  const [batchRes, setBatchRes] = useState([]);
  const [gwSearch, setGwSearch] = useState("");
  const [gwFilter, setGwFilter] = useState("all");
  const [luhnInput, setLuhnInput] = useState("");

  // Load BIN database and gateways from public/data/
  useEffect(() => {
    fetch("/data/bins.json")
      .then(r => r.json())
      .then(setDb)
      .catch(e => setLoadErr("No se pudo cargar bins.json: " + e.message));
    fetch("/data/gateways.json")
      .then(r => r.json())
      .then(setGw)
      .catch(() => {});
  }, []);

  const lookup = useCallback((prefix) => {
    if (!prefix || prefix.length < 4) return [];
    const p = prefix.replace(/\D/g, "").slice(0, 8);
    return db.filter(b => p.startsWith(b.bin) || b.bin.startsWith(p)).slice(0, 20);
  }, [db]);

  const results = useMemo(() => lookup(query), [query, lookup]);

  const runBatch = useCallback(() => {
    const nums = batch.split(/[\n,;|\s]+/).map(s => s.replace(/\D/g, "")).filter(s => s.length >= 4);
    const out = nums.map(num => {
      const prefix = num.slice(0, 8);
      const found = db.filter(b => prefix.startsWith(b.bin) || b.bin.startsWith(prefix))[0] || null;
      return { num, prefix: num.slice(0, 6), found, luhnOk: num.length >= 13 && luhn(num) };
    });
    setBatchRes(out);
  }, [batch, db]);

  const filteredGw = useMemo(() => {
    let list = gateways;
    if (gwFilter !== "all") {
      const map = { pci: "pci", token: "token", "2fa": "dos factores", bio: "biom", fraud: "fraude" };
      list = list.filter(g => g.security.toLowerCase().includes(map[gwFilter] || gwFilter));
    }
    if (gwSearch.trim()) {
      const q = gwSearch.toLowerCase();
      list = list.filter(g => g.name.toLowerCase().includes(q) || g.security.toLowerCase().includes(q));
    }
    return list;
  }, [gateways, gwFilter, gwSearch]);

  const stats = useMemo(() => {
    const schemes = {};
    const countries = {};
    db.forEach(b => {
      schemes[b.scheme] = (schemes[b.scheme] || 0) + 1;
      countries[b.country] = (countries[b.country] || 0) + 1;
    });
    return {
      total: db.length,
      schemes: Object.entries(schemes).sort((a,b) => b[1]-a[1]).slice(0, 5),
      countries: Object.entries(countries).sort((a,b) => b[1]-a[1]).slice(0, 5),
      credit: db.filter(b => b.type === "credit").length,
      debit:  db.filter(b => b.type === "debit").length,
      prepaid: db.filter(b => b.prepaid).length,
    };
  }, [db]);

  const luhnNum = luhnInput.replace(/\D/g, "");
  const luhnValid = luhnNum.length >= 8 ? luhn(luhnNum) : null;

  return (
    <div style={{ background: "#060810", minHeight: "100vh", display: "flex", flexDirection: "column", fontFamily: "'IBM Plex Mono','JetBrains Mono',monospace", color: "#e5e5e7" }}>
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;600;700&family=Orbitron:wght@700;800;900&display=swap');
        *{box-sizing:border-box;margin:0;padding:0}
        ::-webkit-scrollbar{width:3px;height:3px}::-webkit-scrollbar-track{background:#060810}::-webkit-scrollbar-thumb{background:#1a2235;border-radius:2px}
        button{font-family:inherit;cursor:pointer;transition:all .12s}
        input:focus,textarea:focus{outline:none;border-color:#bf5af244!important}
        @keyframes fadeIn{from{opacity:0;transform:translateY(3px)}to{opacity:1;transform:none}}
        @keyframes blink{0%,100%{opacity:1}50%{opacity:.3}}
      `}</style>

      {/* Header */}
      <header style={{ background: "#080c14", borderBottom: "1px solid #12182a", padding: "8px 16px", display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          {onBack && (
            <button onClick={onBack} style={{ background: "transparent", border: "1px solid #1a2540", borderRadius: 6, padding: "4px 10px", color: "#4a5568", fontSize: 9, fontWeight: 600, letterSpacing: 1 }}>
              ← HUB
            </button>
          )}
          <div style={{ width: 28, height: 28, borderRadius: 6, background: "#bf5af218", border: "1px solid #bf5af233", display: "flex", alignItems: "center", justifyContent: "center", fontSize: 14 }}>💳</div>
          <h1 style={{ fontFamily: "'Orbitron'", fontSize: 16, fontWeight: 900, color: "#e5e5e7", letterSpacing: 3, margin: 0 }}>
            BIN<span style={{ color: "#bf5af2" }}>CHECK</span>
          </h1>
          <span style={{ fontSize: 7, color: "#bf5af2", background: "#bf5af215", padding: "2px 6px", borderRadius: 3, letterSpacing: 1, fontWeight: 600 }}>v1.0</span>
        </div>
        {db.length > 0 && (
          <div style={{ display: "flex", gap: 16, alignItems: "center" }}>
            {[
              { l: "BINs", v: db.length.toLocaleString(), c: "#bf5af2" },
              { l: "CREDIT", v: stats.credit.toLocaleString(), c: "#32d74b" },
              { l: "DEBIT",  v: stats.debit.toLocaleString(),  c: "#0a84ff" },
              { l: "PREPAID", v: stats.prepaid.toLocaleString(), c: "#ffd60a" },
            ].map(s => (
              <div key={s.l}>
                <span style={{ fontSize: 13, fontWeight: 900, color: s.c, fontFamily: "'Orbitron'" }}>{s.v}</span>
                <span style={{ fontSize: 7, color: "#3a4555", marginLeft: 5, letterSpacing: 1 }}>{s.l}</span>
              </div>
            ))}
          </div>
        )}
      </header>

      {loadErr && (
        <div style={{ background: "#ff2d5510", border: "1px solid #ff2d5530", margin: 12, padding: "8px 12px", borderRadius: 7, fontSize: 9, color: "#ff2d55" }}>
          {loadErr} — Ejecuta <code>npm run dev</code> desde el directorio del proyecto para servir los archivos estáticos.
        </div>
      )}

      <div style={{ flex: 1, display: "flex", overflow: "hidden" }}>

        {/* Sidebar */}
        <aside style={{ width: 260, background: "#080c14", borderRight: "1px solid #12182a", display: "flex", flexDirection: "column", flexShrink: 0, overflowY: "auto" }}>
          <div style={{ display: "flex", borderBottom: "1px solid #0e1424" }}>
            {[{ id: "lookup", l: "Lookup" }, { id: "batch", l: "Batch" }, { id: "luhn", l: "Luhn" }].map(t => (
              <button key={t.id} onClick={() => setTab(t.id)}
                style={{ flex: 1, padding: "8px 0", background: "transparent", border: "none", borderBottom: tab === t.id ? "2px solid #bf5af2" : "2px solid transparent", color: tab === t.id ? "#e5e5e7" : "#4a5568", fontSize: 9, fontWeight: 600 }}>
                {t.l}
              </button>
            ))}
          </div>

          {tab === "lookup" && (
            <div style={{ padding: 10, display: "flex", flexDirection: "column", gap: 8 }}>
              <div style={{ fontSize: 7, color: "#3a4555", letterSpacing: 1 }}>INGRESA BIN (6–8 DÍGITOS)</div>
              <input value={query} onChange={e => setQuery(e.target.value.replace(/\D/g, "").slice(0, 8))}
                placeholder="424242  →  Visa test"
                maxLength={8}
                style={{ width: "100%", background: "#060810", border: "1px solid #1a2540", borderRadius: 6, padding: "9px 10px", color: "#bf5af2", fontSize: 16, fontFamily: "'Orbitron'", letterSpacing: 3, textAlign: "center" }} />
              {query.length > 0 && query.length < 4 && (
                <div style={{ fontSize: 8, color: "#4a5568" }}>Ingresa al menos 4 dígitos</div>
              )}
              {results.length > 0 && (
                <div style={{ fontSize: 7, color: "#bf5af2", background: "#bf5af210", border: "1px solid #bf5af220", borderRadius: 4, padding: "3px 7px" }}>
                  {results.length} coincidencia{results.length !== 1 ? "s" : ""}
                </div>
              )}
              {/* Scheme stats */}
              {db.length > 0 && (
                <div style={{ marginTop: 8 }}>
                  <div style={{ fontSize: 7, color: "#3a4555", letterSpacing: 1, marginBottom: 5 }}>DB — TOP SCHEMES</div>
                  {stats.schemes.map(([s, n]) => (
                    <div key={s} style={{ display: "flex", alignItems: "center", gap: 6, marginBottom: 4 }}>
                      <div style={{ width: 28, height: 18, borderRadius: 3, background: `${SCHEME_COLOR[s] || "#4a5568"}22`, display: "flex", alignItems: "center", justifyContent: "center" }}>
                        <span style={{ fontSize: 7, fontWeight: 800, color: SCHEME_COLOR[s] || "#4a5568" }}>{schemeIcon(s)}</span>
                      </div>
                      <div style={{ flex: 1, height: 4, background: "#0e1424", borderRadius: 2, overflow: "hidden" }}>
                        <div style={{ width: `${(n / stats.total) * 100}%`, height: "100%", background: SCHEME_COLOR[s] || "#4a5568", borderRadius: 2 }} />
                      </div>
                      <span style={{ fontSize: 7, color: "#4a5568", width: 36, textAlign: "right" }}>{n.toLocaleString()}</span>
                    </div>
                  ))}
                  <div style={{ fontSize: 7, color: "#3a4555", letterSpacing: 1, margin: "10px 0 5px" }}>TOP PAÍSES</div>
                  {stats.countries.map(([cc, n]) => (
                    <div key={cc} style={{ display: "flex", alignItems: "center", gap: 6, marginBottom: 3 }}>
                      <span style={{ fontSize: 11, width: 24 }}>{flag(cc)}</span>
                      <span style={{ fontSize: 8, color: "#8e8e93", width: 20 }}>{cc}</span>
                      <div style={{ flex: 1, height: 3, background: "#0e1424", borderRadius: 2, overflow: "hidden" }}>
                        <div style={{ width: `${(n / stats.countries[0][1]) * 100}%`, height: "100%", background: "#bf5af2", borderRadius: 2 }} />
                      </div>
                      <span style={{ fontSize: 7, color: "#4a5568", width: 28, textAlign: "right" }}>{n}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {tab === "batch" && (
            <div style={{ padding: 10, display: "flex", flexDirection: "column", gap: 8 }}>
              <div style={{ fontSize: 7, color: "#3a4555", letterSpacing: 1 }}>PEGA NÚMEROS (uno por línea)</div>
              <textarea value={batch} onChange={e => setBatch(e.target.value)}
                placeholder={"4242424242424242\n5555555555554444\n378282246310005"}
                rows={8}
                style={{ width: "100%", background: "#060810", border: "1px solid #1a2540", borderRadius: 6, padding: "7px 9px", color: "#e5e5e7", fontSize: 10, fontFamily: "monospace", resize: "vertical" }} />
              <button onClick={runBatch}
                style={{ padding: "8px 0", background: "#bf5af212", border: "1px solid #bf5af233", borderRadius: 7, color: "#bf5af2", fontSize: 9, fontWeight: 700 }}>
                ⚡ VERIFICAR BATCH
              </button>
              {batchRes.length > 0 && (
                <div style={{ fontSize: 8, color: "#4a5568" }}>
                  {batchRes.filter(r => r.found).length}/{batchRes.length} encontrados ·{" "}
                  {batchRes.filter(r => r.luhnOk).length} Luhn válidos
                </div>
              )}
            </div>
          )}

          {tab === "luhn" && (
            <div style={{ padding: 10, display: "flex", flexDirection: "column", gap: 8 }}>
              <div style={{ fontSize: 7, color: "#3a4555", letterSpacing: 1 }}>VALIDAR ALGORITMO LUHN</div>
              <input value={luhnInput}
                onChange={e => setLuhnInput(e.target.value.replace(/[^\d\s-]/g, ""))}
                placeholder="4242 4242 4242 4242"
                style={{ width: "100%", background: "#060810", border: `1px solid ${luhnValid === null ? "#1a2540" : luhnValid ? "#32d74b44" : "#ff2d5544"}`, borderRadius: 6, padding: "9px 10px", color: luhnValid === null ? "#e5e5e7" : luhnValid ? "#32d74b" : "#ff2d55", fontSize: 13, fontFamily: "monospace", letterSpacing: 2, textAlign: "center" }} />
              {luhnNum.length > 0 && (
                <div style={{ background: luhnValid ? "#32d74b08" : "#ff2d5508", border: `1px solid ${luhnValid ? "#32d74b22" : "#ff2d5522"}`, borderRadius: 6, padding: "10px 12px", textAlign: "center" }}>
                  <div style={{ fontSize: 20, fontWeight: 900, color: luhnValid ? "#32d74b" : "#ff2d55", fontFamily: "'Orbitron'", letterSpacing: 1 }}>
                    {luhnValid === null ? "—" : luhnValid ? "VÁLIDO" : "INVÁLIDO"}
                  </div>
                  <div style={{ fontSize: 8, color: "#4a5568", marginTop: 3 }}>{luhnNum.length} dígitos</div>
                </div>
              )}
              <div style={{ fontSize: 8, color: "#3a4555", lineHeight: 1.6 }}>
                El algoritmo Luhn verifica que la secuencia numérica de una tarjeta es matemáticamente válida. No verifica que la tarjeta exista o tenga fondos.
              </div>
            </div>
          )}
        </aside>

        {/* Main */}
        <main style={{ flex: 1, overflowY: "auto", padding: 12, display: "flex", gap: 12 }}>
          {/* BIN Lookup / Batch results */}
          <div style={{ flex: 1, display: "flex", flexDirection: "column", gap: 6 }}>

            {tab === "lookup" && (
              <>
                {db.length === 0 && !loadErr && (
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "center", flexDirection: "column", gap: 10, padding: 60 }}>
                    <div style={{ fontSize: 9, color: "#4a5568", animation: "blink 1.2s infinite" }}>Cargando base de datos BIN...</div>
                  </div>
                )}
                {db.length > 0 && query.length < 4 && (
                  <div style={{ display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", gap: 10, padding: 60, color: "#2a3345" }}>
                    <div style={{ fontSize: 40 }}>💳</div>
                    <div style={{ fontSize: 12, letterSpacing: 2, fontFamily: "'Orbitron'" }}>BIN CHECKER</div>
                    <div style={{ fontSize: 9, color: "#1a2235", textAlign: "center", maxWidth: 300, lineHeight: 1.8 }}>
                      Ingresa los primeros 4–8 dígitos de un número de tarjeta para identificar scheme, tipo, banco y país de emisión.<br/>
                      Base: <span style={{ color: "#bf5af2" }}>{db.length.toLocaleString()} BINs</span> de {stats.schemes.length} redes.
                    </div>
                  </div>
                )}
                {results.length > 0 && results.map((b, i) => <BINCard key={i} bin={b} full />)}
                {query.length >= 4 && results.length === 0 && (
                  <div style={{ padding: 30, textAlign: "center", color: "#3a4555", fontSize: 10 }}>BIN {query} no encontrado en la base de datos</div>
                )}
              </>
            )}

            {tab === "batch" && batchRes.length > 0 && (
              <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
                {batchRes.map((r, i) => (
                  <div key={i} style={{ background: "#0a0e18", border: "1px solid #12182a", borderRadius: 8, padding: "8px 12px", display: "flex", gap: 10, alignItems: "center" }}>
                    <span style={{ fontSize: 10, color: "#4a5568", fontFamily: "monospace", width: 180, flexShrink: 0 }}>{r.num}</span>
                    <div style={{ flex: 1 }}>
                      {r.found ? (
                        <div style={{ display: "flex", gap: 6, alignItems: "center", flexWrap: "wrap" }}>
                          <span style={{ fontSize: 9, color: SCHEME_COLOR[r.found.scheme] || "#8e8e93", fontWeight: 700 }}>{schemeIcon(r.found.scheme)}</span>
                          <span style={{ fontSize: 8, color: TYPE_COLOR[r.found.type] || "#8e8e93" }}>{r.found.type}</span>
                          <span style={{ fontSize: 8, color: "#8e8e93" }}>{flag(r.found.country)} {r.found.bank || r.found.country}</span>
                        </div>
                      ) : <span style={{ fontSize: 8, color: "#3a4555" }}>BIN no encontrado</span>}
                    </div>
                    <div style={{ display: "flex", gap: 5, flexShrink: 0 }}>
                      <span style={{ fontSize: 7, padding: "1px 5px", borderRadius: 3, background: r.found ? "#32d74b12" : "#1a2540", color: r.found ? "#32d74b" : "#4a5568", fontWeight: 700 }}>DB</span>
                      {r.num.length >= 13 && <span style={{ fontSize: 7, padding: "1px 5px", borderRadius: 3, background: r.luhnOk ? "#0a84ff12" : "#ff2d5512", color: r.luhnOk ? "#0a84ff" : "#ff2d55", fontWeight: 700 }}>LHN</span>}
                    </div>
                  </div>
                ))}
              </div>
            )}

            {tab === "luhn" && (
              <div style={{ display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", gap: 10, padding: 60, color: "#2a3345" }}>
                <div style={{ fontSize: 40 }}>🔢</div>
                <div style={{ fontSize: 12, letterSpacing: 2, fontFamily: "'Orbitron'" }}>LUHN VALIDATOR</div>
                <div style={{ fontSize: 9, color: "#1a2235", textAlign: "center", maxWidth: 300, lineHeight: 1.8 }}>
                  Usa el panel izquierdo para validar la checksum de cualquier número. Acepta espacios y guiones.
                </div>
              </div>
            )}
          </div>

          {/* Gateway Reference panel — always visible */}
          <div style={{ width: 280, flexShrink: 0 }}>
            <div style={{ background: "#080c14", border: "1px solid #12182a", borderRadius: 10, overflow: "hidden", position: "sticky", top: 0 }}>
              <div style={{ padding: "9px 12px", borderBottom: "1px solid #0e1424", display: "flex", alignItems: "center", gap: 6 }}>
                <span style={{ fontSize: 9, color: "#bf5af2", letterSpacing: 2, fontWeight: 700 }}>GATEWAYS</span>
                <span style={{ fontSize: 8, padding: "1px 5px", borderRadius: 3, background: "#bf5af215", color: "#bf5af2" }}>{filteredGw.length}</span>
              </div>
              <div style={{ padding: "8px 10px", borderBottom: "1px solid #0e1424" }}>
                <input value={gwSearch} onChange={e => setGwSearch(e.target.value)} placeholder="Buscar gateway..."
                  style={{ width: "100%", background: "#060810", border: "1px solid #1a2540", borderRadius: 5, padding: "5px 8px", color: "#e5e5e7", fontSize: 9, fontFamily: "monospace", marginBottom: 5 }} />
                <div style={{ display: "flex", gap: 3, flexWrap: "wrap" }}>
                  {[["all","Todos"],["pci","PCI-DSS"],["token","Token"],["2fa","2FA"],["bio","Biom."],["fraud","Fraude"]].map(([v,l]) => (
                    <button key={v} onClick={() => setGwFilter(v)}
                      style={{ fontSize: 7, padding: "2px 5px", background: gwFilter === v ? "#bf5af218" : "transparent", border: `1px solid ${gwFilter === v ? "#bf5af244" : "#1a2540"}`, borderRadius: 3, color: gwFilter === v ? "#bf5af2" : "#4a5568" }}>
                      {l}
                    </button>
                  ))}
                </div>
              </div>
              <div style={{ maxHeight: "calc(100vh - 200px)", overflowY: "auto" }}>
                {filteredGw.map((gw, i) => {
                  const s = gw.security.toLowerCase();
                  const features = [
                    s.includes("pci") && "PCI",
                    s.includes("token") && "Token",
                    s.includes("dos factores") && "2FA",
                    s.includes("biom") && "Bio",
                    s.includes("fraude") && "Fraude",
                  ].filter(Boolean);
                  return (
                    <div key={i} style={{ padding: "7px 12px", borderBottom: "1px solid #0a0e18" }}>
                      <div style={{ fontSize: 9, color: "#e5e5e7", fontWeight: 600, marginBottom: 4 }}>{gw.name}</div>
                      <div style={{ display: "flex", gap: 3, flexWrap: "wrap" }}>
                        {features.length > 0 ? features.map(f => (
                          <span key={f} style={{ fontSize: 6, padding: "1px 4px", borderRadius: 3, background: "#bf5af210", color: "#bf5af2", border: "1px solid #bf5af220" }}>{f}</span>
                        )) : <span style={{ fontSize: 7, color: "#3a4555" }}>Sin info de seguridad</span>}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          </div>
        </main>
      </div>
    </div>
  );
}
