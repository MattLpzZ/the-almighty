import { useState } from "react";
import { useWorkspace } from "../context/WorkspaceContext.jsx";

const AI = "http://localhost:7860";

const CATEGORIES = [
  {
    id: "ecommerce", label: "E-Commerce", color: "#ff9f0a",
    terms: ["WooCommerce", "Shopify", "PrestaShop", "Magento", "OpenCart", "WooCommerce checkout", "Shopify cart"],
  },
  {
    id: "banking", label: "Finanzas", color: "#ffd60a",
    terms: ["banca online", "banco login", "online banking", "portal bancario", "transferencia online"],
  },
  {
    id: "healthcare", label: "Salud", color: "#32d74b",
    terms: ["hospital portal", "sistema salud", "clinica login", "farmacia online", "expediente medico"],
  },
  {
    id: "gov", label: "Gobierno", color: "#0a84ff",
    terms: ["intranet gobierno", "portal ciudadano", "sistema gubernamental", "tramites online", "gob login"],
  },
  {
    id: "education", label: "Educación", color: "#bf5af2",
    terms: ["plataforma educativa", "aula virtual", "moodle login", "campus virtual", "sistema escolar"],
  },
  {
    id: "real_estate", label: "Inmobiliaria", color: "#ff2d55",
    terms: ["portal inmobiliario", "propiedades en venta", "alquiler online", "bienes raices", "real estate"],
  },
];

const GEOS = [
  { code: ".do", label: "Rep. Dominicana" },
  { code: ".mx", label: "México" },
  { code: ".co", label: "Colombia" },
  { code: ".ar", label: "Argentina" },
  { code: ".pe", label: "Perú" },
  { code: ".br", label: "Brasil" },
  { code: ".es", label: "España" },
  { code: ".com", label: "Global (.com)" },
  { code: "",    label: "Sin filtro geo" },
];

const DORK_TPLS = [
  // E-commerce exposure
  (tech, geo) => `"${tech}" inurl:"/wp-admin" site:${geo}`,
  (tech, geo) => `inurl:"/wp-content/plugins" "${tech.toLowerCase()}" site:${geo}`,
  (tech, geo) => `"wc_add_to_cart_params" OR "woocommerce" site:${geo}`,
  (tech, geo) => `intitle:"${tech}" (inurl:cart OR inurl:checkout OR inurl:shop) site:${geo}`,
  (tech, geo) => `"powered by ${tech}" (inurl:tienda OR inurl:store OR inurl:shop) site:${geo}`,

  // Gateway exposure
  (tech, geo) => `"${tech}" (intext:"checkout" OR intext:"pago" OR intext:"payment") ext:php site:${geo}`,
  (tech, geo) => `"${tech}" inurl:"/cart/" -site:${tech.split(" ")[0].toLowerCase()}.com site:${geo}`,

  // Config / exposed files
  (tech, geo) => `"${tech}" (ext:env OR ext:config OR ext:xml OR ext:log) site:${geo}`,
  (tech, geo) => `"${tech}" intitle:"Index of /" (inurl:backup OR inurl:bak OR inurl:old) site:${geo}`,
  (tech, geo) => `"${tech}" inurl:"/phpmyadmin" OR inurl:"/adminer" site:${geo}`,

  // Login panels
  (tech, geo) => `"${tech}" inurl:(login OR signin OR wp-login) site:${geo}`,
  (tech, geo) => `intitle:"${tech}" "admin panel" OR "panel de administración" site:${geo}`,
];

function DomainCard({ hit, onAudit }) {
  return (
    <div style={{
      background: "#04060d", border: "1px solid #0c1220",
      borderLeft: "3px solid #ff2d5540", borderRadius: 5,
      padding: "7px 10px", marginBottom: 4,
      display: "flex", alignItems: "center", gap: 10,
    }}>
      <div style={{ flex: 1, minWidth: 0 }}>
        <div style={{ fontSize: 9, fontWeight: 700, color: "#32d74b" }}>{hit.domain}</div>
        <div style={{ fontSize: 6.5, color: "#3a4555", marginTop: 2, lineHeight: 1.4,
                      overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
          {hit.snippet}
        </div>
      </div>
      <button onClick={() => onAudit(hit.domain)}
        style={{ fontSize: 7, padding: "3px 9px", flexShrink: 0, fontFamily: "inherit",
                 background: "#32d74b14", border: "1px solid #32d74b40",
                 borderRadius: 4, color: "#32d74b", cursor: "pointer", letterSpacing: 0.5 }}>
        AUDITAR
      </button>
    </div>
  );
}

function DorkLine({ dork, onRun }) {
  const [copied, setCopied] = useState(false);
  function copy() {
    navigator.clipboard?.writeText(dork).catch(() => {});
    setCopied(true);
    setTimeout(() => setCopied(false), 1200);
  }
  return (
    <div style={{
      display: "flex", alignItems: "center", gap: 6,
      padding: "5px 10px", background: "#03050b",
      border: "1px solid #0c1220", borderRadius: 4, marginBottom: 3,
    }}>
      <span style={{ flex: 1, fontSize: 7.5, color: "#6a7585",
                     fontFamily: "monospace", wordBreak: "break-all" }}>
        {dork}
      </span>
      <button onClick={copy}
        style={{ fontSize: 6, padding: "2px 6px", flexShrink: 0, fontFamily: "inherit",
                 background: copied ? "#32d74b14" : "#1a2540", border: "none",
                 borderRadius: 3, color: copied ? "#32d74b" : "#4a5568", cursor: "pointer" }}>
        {copied ? "✓" : "COPY"}
      </button>
      <button onClick={() => window.open(`https://www.google.com/search?q=${encodeURIComponent(dork)}`, "_blank")}
        style={{ fontSize: 6, padding: "2px 6px", flexShrink: 0, fontFamily: "inherit",
                 background: "#1a2540", border: "none",
                 borderRadius: 3, color: "#4a5568", cursor: "pointer" }}>
        GOOGLE
      </button>
      <button onClick={() => onRun(dork)}
        style={{ fontSize: 6, padding: "2px 6px", flexShrink: 0, fontFamily: "inherit",
                 background: "#ff2d5514", border: "1px solid #ff2d5530",
                 borderRadius: 3, color: "#ff2d55", cursor: "pointer" }}>
        RUN
      </button>
    </div>
  );
}

export default function DorkGenerator() {
  const { setActiveTarget, addTarget, launchTool } = useWorkspace();

  const [cat,      setCat]      = useState("ecommerce");
  const [geo,      setGeo]      = useState(".do");
  const [custom,   setCustom]   = useState("");
  const [dorks,    setDorks]    = useState([]);
  const [results,  setResults]  = useState([]);
  const [running,  setRunning]  = useState(false);
  const [runDork,  setRunDork]  = useState("");

  const category = CATEGORIES.find(c => c.id === cat);

  function generate() {
    const geoStr = geo ? `site:${geo}` : "";
    const terms  = custom.trim()
      ? [...category.terms.slice(0, 3), ...custom.split(",").map(s => s.trim()).filter(Boolean)]
      : category.terms;

    const out = [];
    terms.forEach(term => {
      DORK_TPLS.slice(0, 3).forEach(tpl => {
        const d = tpl(term, geo || ".com");
        if (!out.includes(d)) out.push(d);
      });
    });
    setDorks(out);
    setResults([]);
  }

  async function runDorkQuery(dork) {
    setRunning(true);
    setRunDork(dork);
    setResults([]);
    try {
      const tech = dork.match(/"([^"]+)"/)?.[1] || dork.split(" ")[0];
      const r = await fetch(`${AI}/api/leads/tech-hunt`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ technology: tech, geo, limit: 25 }),
      });
      const d = await r.json();
      setResults(d.hits || []);
    } catch {}
    setRunning(false);
  }

  function auditDomain(domain) {
    addTarget({ value: domain, type: "domain", addedFrom: "dork-generator" });
    setActiveTarget(domain);
    launchTool("profiler", { value: domain });
  }

  const S = {
    background: "#03050b", border: "1px solid #0c1220",
    borderRadius: 4, padding: "5px 8px", color: "#c8ccd4",
    fontSize: 8, fontFamily: "inherit", outline: "none",
  };

  return (
    <div style={{ height: "100%", display: "flex", flexDirection: "column",
                  background: "#060810", color: "#c8ccd4",
                  fontFamily: "'IBM Plex Mono',monospace", overflow: "hidden" }}>

      {/* Controls */}
      <div style={{ padding: "12px 16px 10px", borderBottom: "1px solid #0b0f1a",
                    display: "flex", gap: 10, alignItems: "flex-end", flexShrink: 0, flexWrap: "wrap" }}>

        {/* Category */}
        <div>
          <div style={{ fontSize: 6, color: "#2a3345", letterSpacing: 1, marginBottom: 4 }}>CATEGORÍA</div>
          <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
            {CATEGORIES.map(c => (
              <button key={c.id} onClick={() => setCat(c.id)}
                style={{ fontSize: 7, padding: "3px 9px", fontFamily: "inherit",
                         background: cat === c.id ? `${c.color}18` : "transparent",
                         border: `1px solid ${cat === c.id ? c.color + "50" : "#0c1220"}`,
                         borderRadius: 4, color: cat === c.id ? c.color : "#3a4555",
                         cursor: "pointer" }}>
                {c.label}
              </button>
            ))}
          </div>
        </div>

        {/* Geo */}
        <div>
          <div style={{ fontSize: 6, color: "#2a3345", letterSpacing: 1, marginBottom: 4 }}>GEO</div>
          <select value={geo} onChange={e => setGeo(e.target.value)} style={{ ...S, width: 140 }}>
            {GEOS.map(g => <option key={g.code} value={g.code}>{g.label}</option>)}
          </select>
        </div>

        {/* Custom keywords */}
        <div style={{ flex: 1, minWidth: 160 }}>
          <div style={{ fontSize: 6, color: "#2a3345", letterSpacing: 1, marginBottom: 4 }}>
            KEYWORDS EXTRA (coma separados)
          </div>
          <input value={custom} onChange={e => setCustom(e.target.value)}
            placeholder="ecommerce, checkout, pago..."
            style={{ ...S, width: "100%" }} />
        </div>

        <button onClick={generate}
          style={{ padding: "5px 14px", fontSize: 8, fontWeight: 700, letterSpacing: 1,
                   background: `${category.color}18`, border: `1px solid ${category.color}50`,
                   borderRadius: 5, color: category.color, cursor: "pointer", fontFamily: "inherit",
                   flexShrink: 0 }}>
          GENERAR
        </button>
      </div>

      {/* Body */}
      <div style={{ flex: 1, overflow: "hidden", display: "flex", gap: 0 }}>

        {/* Left: Dorks list */}
        <div style={{ width: dorks.length ? "44%" : "100%", borderRight: dorks.length ? "1px solid #0b0f1a" : "none",
                      display: "flex", flexDirection: "column", overflow: "hidden" }}>
          {dorks.length === 0 ? (
            <div style={{ flex: 1, display: "flex", flexDirection: "column",
                          alignItems: "center", justifyContent: "center", gap: 10 }}>
              <div style={{ fontSize: 20, color: "#1a2540" }}>◎</div>
              <div style={{ fontSize: 7.5, color: "#2a3345", letterSpacing: 1 }}>
                Selecciona categoría y presiona GENERAR
              </div>
              <div style={{ fontSize: 6.5, color: "#1a2540", maxWidth: 240, textAlign: "center", lineHeight: 1.6 }}>
                Genera dorks de búsqueda para encontrar objetivos que usan tecnologías vulnerables
              </div>
            </div>
          ) : (
            <>
              <div style={{ padding: "8px 12px 6px", borderBottom: "1px solid #080c14",
                            display: "flex", alignItems: "center", gap: 8, flexShrink: 0 }}>
                <span style={{ fontSize: 7, color: "#2a3345" }}>{dorks.length} DORKS</span>
                <span style={{ fontSize: 6, color: "#1a2540" }}>· {category.label} · {geo || "global"}</span>
                <button onClick={() => {
                  navigator.clipboard?.writeText(dorks.join("\n")).catch(() => {});
                }}
                  style={{ marginLeft: "auto", fontSize: 6, padding: "2px 7px", fontFamily: "inherit",
                           background: "#1a2540", border: "none", borderRadius: 3,
                           color: "#4a5568", cursor: "pointer" }}>
                  COPY ALL
                </button>
              </div>
              <div style={{ flex: 1, overflowY: "auto", padding: "8px 10px" }}>
                {dorks.map((d, i) => (
                  <DorkLine key={i} dork={d} onRun={runDorkQuery} />
                ))}
              </div>
            </>
          )}
        </div>

        {/* Right: Results */}
        {dorks.length > 0 && (
          <div style={{ flex: 1, display: "flex", flexDirection: "column", overflow: "hidden" }}>
            <div style={{ padding: "8px 12px 6px", borderBottom: "1px solid #080c14",
                          fontSize: 7, color: "#2a3345", flexShrink: 0 }}>
              {running
                ? <span style={{ color: "#ff2d55" }}>Ejecutando: <span style={{ color: "#ff9f0a" }}>{runDork.slice(0, 50)}</span></span>
                : results.length > 0
                  ? <span><span style={{ color: "#32d74b" }}>{results.length}</span> resultados — click AUDITAR</span>
                  : "Presiona RUN en un dork para buscar objetivos"}
            </div>
            <div style={{ flex: 1, overflowY: "auto", padding: "8px 10px" }}>
              {results.map((hit, i) => (
                <DomainCard key={i} hit={hit} onAudit={auditDomain} />
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
