import { useState } from "react";
import { useWorkspace } from "../context/WorkspaceContext.jsx";

const CATEGORIES = [
  { id:"ecommerce",   label:"E-Commerce",   color:"#f59e0b",
    terms:["WooCommerce","Shopify","PrestaShop","Magento","OpenCart","WooCommerce checkout","Shopify cart"] },
  { id:"banking",     label:"Finanzas",     color:"#eab308",
    terms:["banca online","banco login","online banking","portal bancario","transferencia online"] },
  { id:"healthcare",  label:"Salud",        color:"#22c55e",
    terms:["hospital portal","sistema salud","clinica login","farmacia online","expediente medico"] },
  { id:"gov",         label:"Gobierno",     color:"#3b82f6",
    terms:["intranet gobierno","portal ciudadano","sistema gubernamental","tramites online","gob login"] },
  { id:"education",   label:"Educación",    color:"#8b5cf6",
    terms:["plataforma educativa","aula virtual","moodle login","campus virtual","sistema escolar"] },
  { id:"real_estate", label:"Inmobiliaria", color:"#ef4444",
    terms:["portal inmobiliario","propiedades en venta","alquiler online","bienes raices","real estate"] },
];

const GEOS = [
  { code:".do", label:"Rep. Dominicana" },
  { code:".mx", label:"México" },
  { code:".co", label:"Colombia" },
  { code:".ar", label:"Argentina" },
  { code:".pe", label:"Perú" },
  { code:".br", label:"Brasil" },
  { code:".es", label:"España" },
  { code:".com", label:"Global (.com)" },
  { code:"",    label:"Sin filtro geo" },
];

const DORK_TPLS = [
  (t, g) => `"${t}" inurl:"/wp-admin" site:${g}`,
  (t, g) => `inurl:"/wp-content/plugins" "${t.toLowerCase()}" site:${g}`,
  (t, g) => `"${t}" (intext:"checkout" OR intext:"pago" OR intext:"payment") ext:php site:${g}`,
  (t, g) => `intitle:"${t}" (inurl:cart OR inurl:checkout OR inurl:shop) site:${g}`,
  (t, g) => `"${t}" (ext:env OR ext:config OR ext:xml OR ext:log) site:${g}`,
  (t, g) => `"${t}" intitle:"Index of /" (inurl:backup OR inurl:bak OR inurl:old) site:${g}`,
  (t, g) => `"${t}" inurl:(login OR signin OR wp-login) site:${g}`,
  (t, g) => `intitle:"${t}" "admin panel" OR "panel de administración" site:${g}`,
];

function DorkRow({ dork }) {
  const [copied, setCopied] = useState(false);

  function copy() {
    navigator.clipboard?.writeText(dork).catch(() => {});
    setCopied(true);
    setTimeout(() => setCopied(false), 1200);
  }

  return (
    <div style={{
      display:"flex", alignItems:"center", gap:8,
      padding:"9px 12px",
      background:"#0a0a0a", border:"1px solid #1a1a1a",
      borderRadius:6, marginBottom:4,
    }}>
      <span style={{
        flex:1, fontFamily:"var(--font-mono)", fontSize:10,
        color:"#444", lineHeight:1.5, wordBreak:"break-all",
      }}>{dork}</span>

      <div style={{ display:"flex", gap:4, flexShrink:0 }}>
        <button
          onClick={copy}
          style={{
            height:24, padding:"0 10px", borderRadius:4,
            background: copied ? "rgba(34,197,94,.1)" : "transparent",
            border:`1px solid ${copied ? "rgba(34,197,94,.3)" : "#282828"}`,
            color: copied ? "#22c55e" : "#444",
            fontFamily:"var(--font-mono)", fontSize:8, letterSpacing:1, cursor:"pointer",
            transition:"all .1s",
          }}>
          {copied ? "✓ COPIED" : "COPY"}
        </button>
        <button
          onClick={() => window.open(`https://www.google.com/search?q=${encodeURIComponent(dork)}`, "_blank")}
          style={{
            height:24, padding:"0 10px", borderRadius:4,
            background:"transparent", border:"1px solid #282828",
            color:"#444", fontFamily:"var(--font-mono)", fontSize:8,
            letterSpacing:1, cursor:"pointer",
            transition:"all .1s",
          }}
          onMouseEnter={e => { e.currentTarget.style.borderColor="#fff"; e.currentTarget.style.color="#fff"; }}
          onMouseLeave={e => { e.currentTarget.style.borderColor="#282828"; e.currentTarget.style.color="#444"; }}>
          GOOGLE ↗
        </button>
      </div>
    </div>
  );
}

export default function DorkGenerator() {
  const { addTarget, setActiveTarget } = useWorkspace();

  const [cat,    setCat]    = useState("ecommerce");
  const [geo,    setGeo]    = useState(".do");
  const [custom, setCustom] = useState("");
  const [dorks,  setDorks]  = useState([]);

  const category = CATEGORIES.find(c => c.id === cat);

  function generate() {
    const terms = custom.trim()
      ? [...category.terms.slice(0, 3), ...custom.split(",").map(s => s.trim()).filter(Boolean)]
      : category.terms;

    const geoStr = geo || ".com";
    const out = [];
    terms.forEach(term => {
      DORK_TPLS.forEach(tpl => {
        const d = tpl(term, geoStr);
        if (!out.includes(d)) out.push(d);
      });
    });
    setDorks(out);
  }

  function copyAll() {
    navigator.clipboard?.writeText(dorks.join("\n")).catch(() => {});
  }

  return (
    <div style={{ display:"flex", flexDirection:"column", flex:1, overflow:"hidden", background:"#000" }}>

      {/* Controls bar */}
      <div style={{
        padding:"12px 20px", borderBottom:"1px solid #1a1a1a",
        display:"flex", gap:12, alignItems:"flex-end",
        flexShrink:0, flexWrap:"wrap",
      }}>

        {/* Category pills */}
        <div>
          <div style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#444", letterSpacing:1, marginBottom:6 }}>CATEGORY</div>
          <div style={{ display:"flex", gap:4, flexWrap:"wrap" }}>
            {CATEGORIES.map(c => (
              <button key={c.id} onClick={() => setCat(c.id)} style={{
                height:26, padding:"0 10px", borderRadius:4,
                background: cat === c.id ? `${c.color}14` : "transparent",
                border:`1px solid ${cat === c.id ? c.color+"40" : "#282828"}`,
                color: cat === c.id ? c.color : "#444",
                fontFamily:"var(--font-mono)", fontSize:9, letterSpacing:.5,
                cursor:"pointer", transition:"all .1s",
              }}>{c.label}</button>
            ))}
          </div>
        </div>

        {/* Geo */}
        <div>
          <div style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#444", letterSpacing:1, marginBottom:6 }}>GEO</div>
          <select
            value={geo}
            onChange={e => setGeo(e.target.value)}
            style={{
              height:30, padding:"0 8px",
              background:"#0a0a0a", border:"1px solid #282828",
              borderRadius:5, color:"#888",
              fontFamily:"var(--font-mono)", fontSize:10, outline:"none",
            }}>
            {GEOS.map(g => <option key={g.code} value={g.code}>{g.label}</option>)}
          </select>
        </div>

        {/* Custom keywords */}
        <div style={{ flex:1, minWidth:180 }}>
          <div style={{ fontFamily:"var(--font-mono)", fontSize:8, color:"#444", letterSpacing:1, marginBottom:6 }}>EXTRA KEYWORDS <span style={{ color:"#333" }}>(comma separated)</span></div>
          <input
            value={custom}
            onChange={e => setCustom(e.target.value)}
            onKeyDown={e => e.key === "Enter" && generate()}
            placeholder="Laravel, Stripe, payment..."
            style={{
              width:"100%", height:30, padding:"0 10px",
              background:"#0a0a0a", border:"1px solid #282828",
              borderRadius:5, color:"#fff",
              fontFamily:"var(--font-mono)", fontSize:10, outline:"none",
            }}
          />
        </div>

        <button
          onClick={generate}
          style={{
            height:30, padding:"0 20px", borderRadius:5,
            background:"#fff", border:"1px solid #fff",
            color:"#000", fontFamily:"var(--font-mono)",
            fontSize:10, fontWeight:700, letterSpacing:1,
            cursor:"pointer", flexShrink:0,
          }}>
          GENERATE →
        </button>
      </div>

      {/* Dork list */}
      <div style={{ flex:1, overflowY:"auto", padding:"16px 20px" }}>

        {dorks.length === 0 ? (
          <div style={{
            flex:1, display:"flex", flexDirection:"column",
            alignItems:"center", justifyContent:"center",
            gap:10, padding:"80px 0",
          }}>
            <div style={{ width:40, height:40, borderRadius:10, background:"#0a0a0a", border:"1px solid #1a1a1a", display:"flex", alignItems:"center", justifyContent:"center", fontSize:18 }}>◇</div>
            <div style={{ fontFamily:"var(--font-mono)", fontSize:11, color:"#333", letterSpacing:2 }}>NO DORKS YET</div>
            <div style={{ fontSize:11, color:"#1a1a1a", textAlign:"center", maxWidth:280, lineHeight:1.6 }}>
              Select a category and press GENERATE to build ready-to-use Google dorks
            </div>
          </div>
        ) : (
          <>
            {/* Header row */}
            <div style={{ display:"flex", alignItems:"center", gap:10, marginBottom:14 }}>
              <div style={{ display:"flex", alignItems:"center", gap:8 }}>
                <span style={{ fontFamily:"var(--font-mono)", fontSize:11, fontWeight:700, color:"#fff" }}>{dorks.length}</span>
                <span style={{ fontFamily:"var(--font-mono)", fontSize:9, color:"#444" }}>DORKS · {category.label} · {geo || "global"}</span>
              </div>
              <div style={{ flex:1, height:1, background:"#1a1a1a" }} />
              <button
                onClick={copyAll}
                style={{
                  height:26, padding:"0 12px", borderRadius:4,
                  background:"transparent", border:"1px solid #282828",
                  color:"#444", fontFamily:"var(--font-mono)", fontSize:8,
                  letterSpacing:1, cursor:"pointer",
                }}>
                COPY ALL
              </button>
            </div>

            {dorks.map((d, i) => <DorkRow key={i} dork={d} />)}
          </>
        )}
      </div>
    </div>
  );
}
