import { useState, useMemo, useCallback } from "react";
import { BINS as BINS_DB, GATEWAYS as GW_DB } from "../data/bins-data.js";

const SCHEME_COLOR = { visa:"#1a1f71", mastercard:"#eb001b", amex:"#007bc1", discover:"#ff6600", unionpay:"#de0000", maestro:"#6f2c91", jcb:"#003087", unknown:"#444" };
const TYPE_COLOR   = { credit:"#22c55e", debit:"#3b82f6", prepaid:"#f59e0b", unknown:"#888" };
const schemeIcon   = s => ({ visa:"Visa", mastercard:"MC", amex:"Amex", discover:"Disc", unionpay:"UP", maestro:"Mae", jcb:"JCB" }[s] || s?.toUpperCase() || "?");

function flag(cc) {
  if (!cc || cc.length !== 2) return "";
  return String.fromCodePoint(...[...cc.toUpperCase()].map(c => c.charCodeAt(0) + 127397));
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

function BINCard({ bin }) {
  const sColor = SCHEME_COLOR[bin.scheme] || SCHEME_COLOR.unknown;
  const tColor = TYPE_COLOR[bin.prepaid ? "prepaid" : bin.type] || TYPE_COLOR.unknown;
  const typeLabel = bin.prepaid ? "PREPAID" : (bin.type || "unknown").toUpperCase();

  return (
    <div style={{
      background:"#0a0a0a", border:"1px solid #1a1a1a",
      borderRadius:8, padding:"12px 14px",
      animation:"fadeIn .12s ease",
    }}>
      <div style={{ display:"flex", justifyContent:"space-between", alignItems:"flex-start", gap:10 }}>
        <div style={{ display:"flex", alignItems:"center", gap:10, flex:1, minWidth:0 }}>
          <div style={{
            width:44, height:28, borderRadius:5,
            background:`${sColor}18`, border:`1px solid ${sColor}30`,
            display:"flex", alignItems:"center", justifyContent:"center", flexShrink:0,
          }}>
            <span style={{ fontSize:9, fontWeight:900, color:sColor, letterSpacing:.5 }}>{schemeIcon(bin.scheme)}</span>
          </div>
          <div style={{ flex:1, minWidth:0 }}>
            <div style={{ display:"flex", alignItems:"center", gap:6, flexWrap:"wrap", marginBottom:3 }}>
              <span style={{ fontFamily:"var(--font-mono)", fontSize:14, fontWeight:700, color:"#fff" }}>{bin.bin}</span>
              <span style={{
                fontFamily:"var(--font-mono)", fontSize:7.5, padding:"1px 5px", borderRadius:3,
                background:`${tColor}14`, color:tColor, fontWeight:700, letterSpacing:.5,
              }}>{typeLabel}</span>
            </div>
            <div style={{ fontSize:10, color:"#444" }}>
              {flag(bin.country)} {bin.bank || "Unknown Bank"}{bin.city ? ` · ${bin.city}` : ""}
            </div>
          </div>
        </div>
        <div style={{ textAlign:"right", flexShrink:0 }}>
          <div style={{ fontFamily:"var(--font-mono)", fontSize:10, color:"#444" }}>{bin.country}</div>
          <div style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#333" }}>{bin.len || 16}d</div>
        </div>
      </div>
      {bin.phone && (
        <div style={{ marginTop:8, paddingTop:8, borderTop:"1px solid #111", fontFamily:"var(--font-mono)", fontSize:9, color:"#333" }}>
          Bank tel: {bin.phone}
        </div>
      )}
    </div>
  );
}

export default function BINChecker() {
  const db       = BINS_DB;
  const gateways = GW_DB;

  const [tab,       setTab]       = useState("lookup");
  const [query,     setQuery]     = useState("");
  const [batch,     setBatch]     = useState("");
  const [batchRes,  setBatchRes]  = useState([]);
  const [gwSearch,  setGwSearch]  = useState("");
  const [gwFilter,  setGwFilter]  = useState("all");
  const [luhnInput, setLuhnInput] = useState("");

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
      const found  = db.filter(b => prefix.startsWith(b.bin) || b.bin.startsWith(prefix))[0] || null;
      return { num, found, luhnOk: num.length >= 13 && luhn(num) };
    });
    setBatchRes(out);
  }, [batch, db]);

  const filteredGw = useMemo(() => {
    let list = gateways;
    if (gwFilter !== "all") {
      const map = { pci:"pci", token:"token", "2fa":"dos factores", bio:"biom", fraud:"fraude" };
      list = list.filter(g => g.security.toLowerCase().includes(map[gwFilter] || gwFilter));
    }
    if (gwSearch.trim()) {
      const q = gwSearch.toLowerCase();
      list = list.filter(g => g.name.toLowerCase().includes(q) || g.security.toLowerCase().includes(q));
    }
    return list;
  }, [gateways, gwFilter, gwSearch]);

  const stats = useMemo(() => {
    const schemes = {}, countries = {};
    db.forEach(b => {
      schemes[b.scheme]   = (schemes[b.scheme] || 0) + 1;
      countries[b.country] = (countries[b.country] || 0) + 1;
    });
    return {
      total: db.length,
      schemes: Object.entries(schemes).sort((a,b) => b[1]-a[1]).slice(0, 5),
      countries: Object.entries(countries).sort((a,b) => b[1]-a[1]).slice(0, 5),
      credit:  db.filter(b => b.type === "credit").length,
      debit:   db.filter(b => b.type === "debit").length,
      prepaid: db.filter(b => b.prepaid).length,
    };
  }, [db]);

  const luhnNum   = luhnInput.replace(/\D/g, "");
  const luhnValid = luhnNum.length >= 8 ? luhn(luhnNum) : null;

  const TAB_STYLE = (active) => ({
    flex:1, height:36, background:"transparent", border:"none",
    borderBottom: active ? "2px solid #fff" : "2px solid transparent",
    color: active ? "#fff" : "#444",
    fontFamily:"var(--font-mono)", fontSize:9, fontWeight:600, letterSpacing:.5,
    cursor:"pointer", transition:"all .1s", marginBottom:-1,
  });

  const INPUT = {
    width:"100%", height:30, padding:"0 10px",
    background:"#0a0a0a", border:"1px solid #282828",
    borderRadius:5, color:"#fff",
    fontFamily:"var(--font-mono)", fontSize:10, outline:"none",
  };

  return (
    <div style={{ display:"flex", flexDirection:"column", flex:1, overflow:"hidden", background:"#000" }}>
      <style>{`@keyframes fadeIn{from{opacity:0;transform:translateY(3px)}to{opacity:1;transform:none}}`}</style>

      {/* Stats strip */}
      <div style={{
        display:"flex", alignItems:"center", gap:20,
        padding:"10px 20px", borderBottom:"1px solid #1a1a1a",
        flexShrink:0,
      }}>
        {[
          { l:"BINs DB", v:db.length.toLocaleString(), c:"#fff" },
          { l:"CREDIT",  v:stats.credit.toLocaleString(), c:"#22c55e" },
          { l:"DEBIT",   v:stats.debit.toLocaleString(),  c:"#3b82f6" },
          { l:"PREPAID", v:stats.prepaid.toLocaleString(), c:"#f59e0b" },
        ].map(s => (
          <div key={s.l} style={{ display:"flex", alignItems:"baseline", gap:5 }}>
            <span style={{ fontFamily:"var(--font-mono)", fontSize:14, fontWeight:700, color:s.c }}>{s.v}</span>
            <span style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#444", letterSpacing:1 }}>{s.l}</span>
          </div>
        ))}
      </div>

      <div style={{ flex:1, display:"flex", overflow:"hidden" }}>

        {/* ── SIDEBAR ── */}
        <div style={{ width:260, flexShrink:0, borderRight:"1px solid #1a1a1a", display:"flex", flexDirection:"column", overflowY:"auto" }}>

          {/* Tabs */}
          <div style={{ display:"flex", borderBottom:"1px solid #1a1a1a" }}>
            {[{ id:"lookup", l:"Lookup" }, { id:"batch", l:"Batch" }, { id:"luhn", l:"Luhn" }].map(t => (
              <button key={t.id} onClick={() => setTab(t.id)} style={TAB_STYLE(tab === t.id)}>{t.l}</button>
            ))}
          </div>

          <div style={{ padding:12, display:"flex", flexDirection:"column", gap:10 }}>

            {tab === "lookup" && (
              <>
                <div style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#444", letterSpacing:1 }}>BIN (6–8 DIGITS)</div>
                <input
                  value={query}
                  onChange={e => setQuery(e.target.value.replace(/\D/g, "").slice(0, 8))}
                  placeholder="424242"
                  maxLength={8}
                  style={{
                    ...INPUT,
                    fontSize:18, letterSpacing:4, textAlign:"center",
                    color:"#fff",
                  }}
                />
                {query.length > 0 && query.length < 4 && (
                  <div style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#333" }}>Enter at least 4 digits</div>
                )}
                {results.length > 0 && (
                  <div style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#22c55e" }}>
                    {results.length} match{results.length !== 1 ? "es" : ""}
                  </div>
                )}

                {/* Scheme chart */}
                {stats.schemes.length > 0 && (
                  <div style={{ marginTop:8 }}>
                    <div style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#444", letterSpacing:1, marginBottom:8 }}>TOP SCHEMES</div>
                    {stats.schemes.map(([s, n]) => (
                      <div key={s} style={{ display:"flex", alignItems:"center", gap:6, marginBottom:5 }}>
                        <div style={{ width:28, height:16, borderRadius:3, background:`${SCHEME_COLOR[s]||"#444"}18`, display:"flex", alignItems:"center", justifyContent:"center", flexShrink:0 }}>
                          <span style={{ fontSize:7, fontWeight:800, color:SCHEME_COLOR[s]||"#444" }}>{schemeIcon(s)}</span>
                        </div>
                        <div style={{ flex:1, height:3, background:"#111", borderRadius:2, overflow:"hidden" }}>
                          <div style={{ width:`${(n/stats.total)*100}%`, height:"100%", background:SCHEME_COLOR[s]||"#444", borderRadius:2 }} />
                        </div>
                        <span style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#444", width:36, textAlign:"right" }}>{n.toLocaleString()}</span>
                      </div>
                    ))}
                  </div>
                )}
              </>
            )}

            {tab === "batch" && (
              <>
                <div style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#444", letterSpacing:1 }}>PASTE NUMBERS</div>
                <textarea
                  value={batch}
                  onChange={e => setBatch(e.target.value)}
                  placeholder={"4242424242424242\n5555555555554444\n378282246310005"}
                  rows={8}
                  style={{
                    width:"100%", padding:"8px 10px",
                    background:"#0a0a0a", border:"1px solid #282828",
                    borderRadius:5, color:"#fff",
                    fontFamily:"var(--font-mono)", fontSize:10,
                    outline:"none", resize:"vertical",
                  }}
                />
                <button
                  onClick={runBatch}
                  style={{
                    height:30, background:"transparent", border:"1px solid #282828",
                    borderRadius:5, color:"#888",
                    fontFamily:"var(--font-mono)", fontSize:9, letterSpacing:1,
                    cursor:"pointer",
                  }}>
                  RUN BATCH
                </button>
                {batchRes.length > 0 && (
                  <div style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#444" }}>
                    {batchRes.filter(r => r.found).length}/{batchRes.length} found ·{" "}
                    {batchRes.filter(r => r.luhnOk).length} Luhn valid
                  </div>
                )}
              </>
            )}

            {tab === "luhn" && (
              <>
                <div style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#444", letterSpacing:1 }}>VALIDATE LUHN</div>
                <input
                  value={luhnInput}
                  onChange={e => setLuhnInput(e.target.value.replace(/[^\d\s-]/g, ""))}
                  placeholder="4242 4242 4242 4242"
                  style={{
                    ...INPUT, fontSize:13, letterSpacing:2, textAlign:"center",
                    borderColor: luhnValid === null ? "#282828" : luhnValid ? "rgba(34,197,94,.4)" : "rgba(239,68,68,.4)",
                    color: luhnValid === null ? "#fff" : luhnValid ? "#22c55e" : "#ef4444",
                  }}
                />
                {luhnNum.length > 0 && (
                  <div style={{
                    padding:"12px", borderRadius:6, textAlign:"center",
                    background: luhnValid ? "rgba(34,197,94,.05)" : "rgba(239,68,68,.05)",
                    border:`1px solid ${luhnValid ? "rgba(34,197,94,.2)" : "rgba(239,68,68,.2)"}`,
                  }}>
                    <div style={{ fontFamily:"var(--font-mono)", fontSize:18, fontWeight:700, color: luhnValid ? "#22c55e" : "#ef4444" }}>
                      {luhnValid === null ? "—" : luhnValid ? "VALID" : "INVALID"}
                    </div>
                    <div style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#444", marginTop:4 }}>{luhnNum.length} digits</div>
                  </div>
                )}
                <div style={{ fontSize:9, color:"#333", lineHeight:1.7 }}>
                  Luhn verifies the number sequence is mathematically valid. It does not verify the card exists or has funds.
                </div>
              </>
            )}
          </div>
        </div>

        {/* ── MAIN CONTENT ── */}
        <div style={{ flex:1, display:"flex", overflow:"hidden" }}>

          {/* Results */}
          <div style={{ flex:1, overflowY:"auto", padding:14, display:"flex", flexDirection:"column", gap:6 }}>

            {tab === "lookup" && (
              <>
                {db.length === 0 && (
                  <div style={{ flex:1, display:"flex", alignItems:"center", justifyContent:"center" }}>
                    <div style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#333" }}>Loading BIN database…</div>
                  </div>
                )}
                {db.length > 0 && query.length < 4 && (
                  <div style={{ flex:1, display:"flex", flexDirection:"column", alignItems:"center", justifyContent:"center", gap:10 }}>
                    <div style={{ width:40, height:40, borderRadius:10, background:"#0a0a0a", border:"1px solid #1a1a1a", display:"flex", alignItems:"center", justifyContent:"center", fontSize:18 }}>◉</div>
                    <div style={{ fontFamily:"var(--font-mono)", fontSize:11, color:"#333", letterSpacing:2 }}>BIN CHECKER</div>
                    <div style={{ fontSize:11, color:"#1a1a1a", textAlign:"center", maxWidth:300, lineHeight:1.7 }}>
                      Enter 4–8 digits to identify scheme, type, bank and country.<br/>
                      Database: <span style={{ color:"#888" }}>{db.length.toLocaleString()} BINs</span>
                    </div>
                  </div>
                )}
                {results.map((b, i) => <BINCard key={i} bin={b} />)}
                {query.length >= 4 && results.length === 0 && (
                  <div style={{ padding:40, textAlign:"center", fontFamily:"var(--font-mono)", fontSize:9, color:"#333" }}>
                    BIN {query} not found in database
                  </div>
                )}
              </>
            )}

            {tab === "batch" && batchRes.length > 0 && batchRes.map((r, i) => (
              <div key={i} style={{
                display:"flex", alignItems:"center", gap:10,
                padding:"8px 12px", background:"#0a0a0a",
                border:"1px solid #1a1a1a", borderRadius:7,
              }}>
                <span style={{ fontFamily:"var(--font-mono)", fontSize:10, color:"#444", width:180, flexShrink:0 }}>{r.num}</span>
                <div style={{ flex:1 }}>
                  {r.found ? (
                    <div style={{ display:"flex", gap:6, alignItems:"center", flexWrap:"wrap" }}>
                      <span style={{ fontFamily:"var(--font-mono)", fontSize:9, color:SCHEME_COLOR[r.found.scheme]||"#888", fontWeight:700 }}>{schemeIcon(r.found.scheme)}</span>
                      <span style={{ fontSize:9, color:"#444" }}>{r.found.type}</span>
                      <span style={{ fontSize:9, color:"#333" }}>{flag(r.found.country)} {r.found.bank || r.found.country}</span>
                    </div>
                  ) : <span style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#333" }}>Not found</span>}
                </div>
                <div style={{ display:"flex", gap:4, flexShrink:0 }}>
                  <span style={{ fontFamily:"var(--font-mono)", fontSize:7.5, padding:"1px 5px", borderRadius:3, background:r.found?"rgba(34,197,94,.1)":"#111", color:r.found?"#22c55e":"#444", fontWeight:700 }}>DB</span>
                  {r.num.length >= 13 && <span style={{ fontFamily:"var(--font-mono)", fontSize:7.5, padding:"1px 5px", borderRadius:3, background:r.luhnOk?"rgba(59,130,246,.1)":"rgba(239,68,68,.1)", color:r.luhnOk?"#3b82f6":"#ef4444", fontWeight:700 }}>LHN</span>}
                </div>
              </div>
            ))}

            {tab === "luhn" && (
              <div style={{ flex:1, display:"flex", flexDirection:"column", alignItems:"center", justifyContent:"center", gap:10 }}>
                <div style={{ fontFamily:"var(--font-mono)", fontSize:11, color:"#333", letterSpacing:2 }}>LUHN VALIDATOR</div>
                <div style={{ fontSize:11, color:"#1a1a1a", textAlign:"center", maxWidth:300, lineHeight:1.7 }}>
                  Use the left panel to validate any card number. Accepts spaces and dashes.
                </div>
              </div>
            )}
          </div>

          {/* Gateway reference panel */}
          <div style={{ width:260, flexShrink:0, borderLeft:"1px solid #1a1a1a", display:"flex", flexDirection:"column" }}>
            <div style={{ padding:"10px 14px", borderBottom:"1px solid #1a1a1a", display:"flex", alignItems:"center", gap:6, flexShrink:0 }}>
              <span style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#444", letterSpacing:1 }}>GATEWAYS</span>
              <span style={{ fontFamily:"var(--font-mono)", fontSize:9, background:"#111", border:"1px solid #1a1a1a", borderRadius:3, padding:"1px 5px", color:"#444" }}>{filteredGw.length}</span>
            </div>
            <div style={{ padding:"8px 10px", borderBottom:"1px solid #1a1a1a", display:"flex", flexDirection:"column", gap:6, flexShrink:0 }}>
              <input
                value={gwSearch}
                onChange={e => setGwSearch(e.target.value)}
                placeholder="Search gateway..."
                style={{
                  width:"100%", height:28, padding:"0 8px",
                  background:"#0a0a0a", border:"1px solid #282828",
                  borderRadius:4, color:"#fff",
                  fontFamily:"var(--font-mono)", fontSize:9, outline:"none",
                }}
              />
              <div style={{ display:"flex", gap:3, flexWrap:"wrap" }}>
                {[["all","All"],["pci","PCI"],["token","Token"],["2fa","2FA"],["bio","Bio"],["fraud","Fraud"]].map(([v,l]) => (
                  <button key={v} onClick={() => setGwFilter(v)} style={{
                    height:20, padding:"0 7px",
                    background: gwFilter===v ? "rgba(255,255,255,.08)" : "transparent",
                    border:`1px solid ${gwFilter===v ? "#282828" : "#1a1a1a"}`,
                    borderRadius:3, color: gwFilter===v ? "#888" : "#444",
                    fontFamily:"var(--font-mono)", fontSize:7.5, cursor:"pointer",
                  }}>{l}</button>
                ))}
              </div>
            </div>
            <div style={{ flex:1, overflowY:"auto" }}>
              {filteredGw.map((gw, i) => {
                const s = gw.security.toLowerCase();
                const features = [
                  s.includes("pci") && "PCI",
                  s.includes("token") && "Token",
                  s.includes("dos factores") && "2FA",
                  s.includes("biom") && "Bio",
                  s.includes("fraude") && "Fraud",
                ].filter(Boolean);
                return (
                  <div key={i} style={{ padding:"8px 14px", borderBottom:"1px solid #0d0d0d" }}>
                    <div style={{ fontSize:10, fontWeight:600, color:"#888", marginBottom:4 }}>{gw.name}</div>
                    <div style={{ display:"flex", gap:3, flexWrap:"wrap" }}>
                      {features.length > 0 ? features.map(f => (
                        <span key={f} style={{ fontFamily:"var(--font-mono)", fontSize:7, padding:"1px 4px", borderRadius:3, background:"rgba(255,255,255,.04)", color:"#444", border:"1px solid #1a1a1a" }}>{f}</span>
                      )) : <span style={{ fontSize:9, color:"#333" }}>No security info</span>}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
