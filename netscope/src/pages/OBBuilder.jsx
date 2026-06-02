import { useState, useCallback } from "react";
import ProxyPanel from "../components/ProxyPanel.jsx";
import { getProxies, getProxyType } from "../utils/proxyStore.js";

// ─── Defaults ────────────────────────────────────────────────────────────────
const DEFAULT_SETTINGS = {
  Name: "", Author: "", SuggestedBots: 100, MaxCPM: 0,
  NeedsProxies: true, OnlySocks: false, OnlySsl: false,
  MaxRedirects: 8, EncodeData: false, SaveEmptyCaptures: false,
  IgnoreResponseErrors: false, AcceptInsecureCertificates: true,
  RandomUA: false, AllowedWordlist1: "Email:Password", AllowedWordlist2: "",
  SaveHitsToTextFile: false, ContinueOnCustom: false,
  Version: "1.1.1 [SB]",
};

const METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"];
const PARSE_MODES = ["LR", "JSON", "REGEX", "CSS", "XPATH"];
const RISK_CHOICES = ["low", "medium", "high", "critical"];
const KEYCHAIN_RESULTS = ["Success", "Failure", "Custom", "Retry", "Ban"];

// ─── Small helpers ────────────────────────────────────────────────────────────
const Label = ({ children }) => (
  <div style={{ fontSize: 8, color: "#4a5568", letterSpacing: 2, marginBottom: 4, fontWeight: 600 }}>{children}</div>
);

const Input = ({ value, onChange, placeholder = "", type = "text", style = {} }) => (
  <input type={type} value={value} onChange={e => onChange(e.target.value)} placeholder={placeholder}
    style={{ width: "100%", background: "#060810", border: "1px solid #1a2540", borderRadius: 6, padding: "6px 8px", color: "#e5e5e7", fontSize: 11, fontFamily: "monospace", ...style }} />
);

const Select = ({ value, onChange, options }) => (
  <select value={value} onChange={e => onChange(e.target.value)}
    style={{ width: "100%", background: "#060810", border: "1px solid #1a2540", borderRadius: 6, padding: "6px 8px", color: "#e5e5e7", fontSize: 11, fontFamily: "monospace", appearance: "none" }}>
    {options.map(o => <option key={o} value={o}>{o}</option>)}
  </select>
);

const Toggle = ({ label, value, onChange }) => (
  <label style={{ display: "flex", alignItems: "center", gap: 8, cursor: "pointer", fontSize: 10, color: value ? "#e5e5e7" : "#4a5568" }}>
    <div onClick={() => onChange(!value)}
      style={{ width: 32, height: 18, borderRadius: 9, background: value ? "#32d74b" : "#1a2540", position: "relative", transition: "background .15s", cursor: "pointer", flexShrink: 0 }}>
      <div style={{ position: "absolute", top: 2, left: value ? 16 : 2, width: 14, height: 14, borderRadius: "50%", background: "#fff", transition: "left .15s" }} />
    </div>
    {label}
  </label>
);

const Card = ({ title, color = "#32d74b", children }) => (
  <div style={{ background: "#080c14", border: "1px solid #12182a", borderRadius: 10, overflow: "hidden", marginBottom: 12 }}>
    <div style={{ padding: "8px 14px", borderBottom: "1px solid #0e1424", background: "#060810" }}>
      <span style={{ fontSize: 9, color, letterSpacing: 2, fontWeight: 700 }}>{title}</span>
    </div>
    <div style={{ padding: 14 }}>{children}</div>
  </div>
);

// ─── Script generator ─────────────────────────────────────────────────────────
function generateScript({ request, keychecks, parses }) {
  const lines = [];

  // REQUEST block
  const method = request.method.toUpperCase();
  lines.push(`#LOGIN REQUEST ${method} "${request.url}"`);
  if (request.body && (method === "POST" || method === "PUT" || method === "PATCH")) {
    lines.push(`  CONTENT "${request.body}"`);
  }
  if (request.contentType) lines.push(`  CONTENTTYPE "${request.contentType}"`);
  request.headers.filter(h => h.key && h.value).forEach(h => {
    lines.push(`  HEADER "${h.key}: ${h.value}"`);
  });
  lines.push("");

  // KEYCHECK block
  if (keychecks.some(kc => kc.keys.some(k => k.trim()))) {
    lines.push("KEYCHECK");
    keychecks.forEach(kc => {
      const validKeys = kc.keys.filter(k => k.trim());
      if (!validKeys.length) return;
      lines.push(`  KEYCHAIN ${kc.result} ${kc.logic}`);
      validKeys.forEach(k => lines.push(`    KEY "${k}"`));
    });
    lines.push("");
  }

  // PARSE blocks
  parses.filter(p => p.name && p.left).forEach(p => {
    if (p.mode === "LR") {
      lines.push(`#${p.name} PARSE "<SOURCE>" LR "${p.left}" "${p.right}" CreateEmpty=${p.createEmpty ? "TRUE" : "FALSE"} -> CAP "${p.name}"`);
    } else if (p.mode === "JSON") {
      lines.push(`#${p.name} PARSE "<SOURCE>" JSON "${p.left}" CreateEmpty=${p.createEmpty ? "TRUE" : "FALSE"} -> CAP "${p.name}"`);
    } else if (p.mode === "REGEX") {
      lines.push(`#${p.name} PARSE "<SOURCE>" REGEX "${p.left}" CreateEmpty=${p.createEmpty ? "TRUE" : "FALSE"} -> CAP "${p.name}"`);
    }
    lines.push("");
  });

  return lines.join("\n");
}

function generateSVB(settings, script, proxies, proxyType) {
  const useProxies = proxies.length > 0 ? true : settings.NeedsProxies;
  const fullSettings = {
    ...DEFAULT_SETTINGS,
    ...settings,
    NeedsProxies: useProxies,
    LastModified: new Date().toISOString(),
    Title: settings.Name,
    IconPath: "Icon\\svbfile.ico",
    Message: null, MessageColor: "#FFFFFFFF", AuthorColor: "#FFFFB266",
    WordlistColor: "#FFB5C2E1", BotsColor: "#FFA8FFFF", CustomInputColor: "#FFD6C7C7",
    CPMColor: "#FFFFFFFF", ProgressColor: "#FFAD93E3", HitsColor: "#FF66FF66",
    CustomColor: "#FFFFB266", ToCheckColor: "#FF7FFFD4", FailsColor: "#FFFF3333",
    RetriesColor: "#FFFFFF99", OcrRateColor: "#FF4698FD", ProxiesColor: "#FFFFFFFF",
    RequiredPlugins: [], DataRules: [], CustomInputs: [], CaptchaUrl: "",
    IsBase64: false, FilterList: [], EvaluateMathOCR: false, SecurityProtocol: 0,
    ForceHeadless: false, AlwaysOpen: false, AlwaysQuit: false, QuitOnBanRetry: false,
    DisableNotifications: false, DisableImageLoading: false, DefaultProfileDirectory: false,
    CustomUserAgent: "", CustomCMDArgs: "", BanLoopEvasionOverride: -1,
    MaxProxyUses: 0, BanProxyAfterGoodStatus: false,
    ProxyType: proxyType || "HTTP",
  };
  const proxyBlock = proxies.length
    ? `\n[PROXIES]\n${proxies.map(p => p.raw).join("\n")}`
    : "";
  return `[SETTINGS]\n${JSON.stringify(fullSettings, null, 2)}\n\n[SCRIPT]\n${script}${proxyBlock}`;
}

// ─── Main Component ───────────────────────────────────────────────────────────
export default function OBBuilder({ onBack }) {
  const [tab, setTab] = useState("settings");

  // Settings state
  const [settings, setSettings] = useState({ Name: "", Author: "", SuggestedBots: 100, MaxCPM: 0, NeedsProxies: true, OnlySocks: false, AllowedWordlist1: "Email:Password", SaveHitsToTextFile: false, IgnoreResponseErrors: false, AcceptInsecureCertificates: true, RandomUA: false, MaxRedirects: 8 });

  // Request state
  const [request, setRequest] = useState({
    method: "POST", url: "", contentType: "application/json",
    body: '{"username":"<USER>","password":"<PASS>"}',
    headers: [
      { key: "User-Agent", value: "Mozilla/5.0" },
      { key: "Accept", value: "application/json" },
      { key: "", value: "" },
    ],
  });

  // Keychecks state
  const [keychecks, setKeychecks] = useState([
    { result: "Success", logic: "OR", keys: ["\"success\":true", ""] },
    { result: "Failure", logic: "OR", keys: ["invalid_credentials", "\"error\":", ""] },
  ]);

  // Parses (captures) state
  const [parses, setParses] = useState([
    { name: "username", mode: "JSON", left: "username", right: "", createEmpty: false },
    { name: "", mode: "LR", left: "", right: "", createEmpty: false },
  ]);

  // Proxy state (kept in sync with proxyStore)
  const [proxies, setProxies] = useState(() => getProxies());
  const [proxyType, setProxyTypeState] = useState(() => getProxyType());

  // Auto-detect state
  const [detectUrl, setDetectUrl] = useState("");
  const [detecting, setDetecting] = useState(false);
  const [detected, setDetected]   = useState(null);

  const autoDetect = async () => {
    if (!detectUrl.trim() || detecting) return;
    setDetecting(true);
    setDetected(null);

    const rawUrl = detectUrl.trim();
    let html = "";
    let fetchNote = "";

    // Multi-proxy fetch — try allorigins, then corsproxy, then direct
    const attempts = [
      async () => {
        const ctrl = new AbortController();
        setTimeout(() => ctrl.abort(), 10000);
        const r = await fetch(`https://api.allorigins.win/get?url=${encodeURIComponent(rawUrl)}`, { signal: ctrl.signal });
        const d = await r.json();
        return d.contents || "";
      },
      async () => {
        const ctrl = new AbortController();
        setTimeout(() => ctrl.abort(), 10000);
        const r = await fetch(`https://corsproxy.io/?${encodeURIComponent(rawUrl)}`, { signal: ctrl.signal });
        return r.text();
      },
      async () => {
        const ctrl = new AbortController();
        setTimeout(() => ctrl.abort(), 6000);
        const r = await fetch(rawUrl, { signal: ctrl.signal, mode: "no-cors" });
        return r.text().catch(() => "");
      },
    ];

    for (let i = 0; i < attempts.length; i++) {
      try { html = await attempts[i](); if (html.length > 50) { fetchNote = i > 0 ? "(via proxy alternativo)" : ""; break; } }
      catch {}
    }

    // Always proceed — even with empty HTML we can infer from URL
    try {

      const parser = new DOMParser();
      const doc = parser.parseFromString(html, "text/html");
      const forms = [...doc.querySelectorAll("form")];
      const loginForm = forms.find(f =>
        f.querySelector('input[type="password"]') ||
        /login|auth|sign.?in|session/i.test(f.getAttribute("action") || f.id || "")
      ) || forms[0];

      if (loginForm) {
        const action = loginForm.getAttribute("action") || "";
        const method = (loginForm.getAttribute("method") || "POST").toUpperCase();
        const inputs = [...loginForm.querySelectorAll("input, select, textarea")].filter(i => i.name);
        const userInp = inputs.find(i => /user|email|login|name|cuenta|correo/i.test(i.name + (i.id || "")));
        const passInp = inputs.find(i => i.type === "password");
        const csrfInp = inputs.find(i => /csrf|_token|token/i.test(i.name));

        const isJson = /content-type.*application\/json|fetch\s*\(|axios\./i.test(html.slice(0, 8000));
        const contentType = isJson ? "application/json" : "application/x-www-form-urlencoded";

        const params = {};
        inputs.filter(i => i.type !== "submit" && i.type !== "button").forEach(i => {
          if (i === userInp) params[i.name] = "<USER>";
          else if (i === passInp) params[i.name] = "<PASS>";
          else if (i === csrfInp) return;
          else params[i.name] = i.value || "";
        });

        const body = isJson
          ? JSON.stringify(params, null, 2)
          : Object.entries(params).map(([k, v]) => `${k}=${v}`).join("&");

        const targetUrl = action ? new URL(action, detectUrl).href : detectUrl;
        const headers = [
          { key: "User-Agent", value: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36" },
          { key: "Accept", value: isJson ? "application/json" : "text/html,application/xhtml+xml" },
          { key: "Referer", value: detectUrl },
          ...(csrfInp ? [{ key: "X-CSRF-Token", value: `<${csrfInp.name.toUpperCase()}>` }] : []),
          { key: "", value: "" },
        ];
        setDetected({ method, url: targetUrl, contentType, body, headers, note: `Form detectado — ${inputs.length} campos` });
      } else {
        // Try to find API patterns in script content
        const apiMatch = html.match(/["'](\/[^"']*(?:login|auth|signin|session)[^"']{0,40})["']/i);
        const baseUrl = (() => { try { return new URL(detectUrl).origin; } catch { return detectUrl; } })();
        const apiUrl = apiMatch ? new URL(apiMatch[1], detectUrl).href : `${baseUrl}/api/auth/login`;
        // Detect platform from URL patterns for smarter defaults
        let platform = "Generic API";
        let defaultBody = '{"username":"<USER>","password":"<PASS>"}';
        if (/wp-login\.php|wordpress/i.test(rawUrl)) { platform = "WordPress"; defaultBody = "log=<USER>&pwd=<PASS>&wp-submit=Log+In"; }
        else if (/login|signin|auth/i.test(rawUrl) && html.includes("_token")) { platform = "Laravel/PHP"; defaultBody = "email=<USER>&password=<PASS>&_token=<TOKEN>"; }

        setDetected({
          method: "POST",
          url: apiUrl,
          contentType: apiMatch || platform === "Generic API" ? "application/json" : "application/x-www-form-urlencoded",
          body: apiMatch ? defaultBody : platform !== "Generic API" ? defaultBody : defaultBody,
          headers: [
            { key: "User-Agent", value: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36" },
            { key: "Accept", value: "application/json, */*" },
            { key: "Content-Type", value: "application/json" },
            { key: "", value: "" },
          ],
          note: apiMatch ? `Endpoint detectado en scripts (${platform}) ${fetchNote}` : `Endpoint inferido — ${platform} ${fetchNote} · Verifica manualmente`,
          warn: !apiMatch,
        });
      }
    } catch (e) {
      // Even on full failure, provide inferred config from URL
      const baseUrl = (() => { try { return new URL(rawUrl).origin; } catch { return rawUrl; } })();
      setDetected({
        method: "POST",
        url: `${baseUrl}/api/auth/login`,
        contentType: "application/json",
        body: '{"username":"<USER>","password":"<PASS>"}',
        headers: [{ key: "User-Agent", value: "Mozilla/5.0" }, { key: "Accept", value: "application/json" }, { key: "", value: "" }],
        note: "Sitio no accesible via proxy — config base generada desde URL",
        warn: true,
      });
    }
    setDetecting(false);
  };

  const applyDetected = () => {
    if (!detected || detected.error) return;
    setReq("method", detected.method);
    setReq("url", detected.url);
    setReq("contentType", detected.contentType);
    setReq("body", detected.body);
    setReq("headers", detected.headers);
    setTab("request");
    setDetected(null);
    setDetectUrl("");
  };

  const setReq = (k, v) => setRequest(r => ({ ...r, [k]: v }));
  const setSett = (k, v) => setSettings(s => ({ ...s, [k]: v }));

  const setHeader = (i, k, v) => setRequest(r => {
    const h = [...r.headers];
    h[i] = { ...h[i], [k]: v };
    if (i === h.length - 1 && (k === "key" ? v : h[i].key)) h.push({ key: "", value: "" });
    return { ...r, headers: h };
  });

  const setKC = (i, k, v) => setKeychecks(kcs => kcs.map((kc, idx) => idx === i ? { ...kc, [k]: v } : kc));
  const setKCKey = (i, j, v) => setKeychecks(kcs => kcs.map((kc, idx) => {
    if (idx !== i) return kc;
    const keys = [...kc.keys]; keys[j] = v;
    if (j === keys.length - 1 && v) keys.push("");
    return { ...kc, keys };
  }));

  const addKC = () => setKeychecks(kcs => [...kcs, { result: "Custom", logic: "OR", keys: ["", ""] }]);
  const removeKC = i => setKeychecks(kcs => kcs.filter((_, idx) => idx !== i));

  const setParse = (i, k, v) => setParses(ps => ps.map((p, idx) => {
    if (idx !== i) return p;
    const np = { ...p, [k]: v };
    return np;
  }));
  const addParse = () => setParses(ps => [...ps, { name: "", mode: "LR", left: "", right: "", createEmpty: false }]);
  const removeParse = i => setParses(ps => ps.filter((_, idx) => idx !== i));

  const script = generateScript({ request, keychecks, parses });
  const svb = generateSVB(settings, script, proxies, proxyType);

  const download = () => {
    const name = settings.Name || "config";
    const blob = new Blob([svb], { type: "text/plain" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a"); a.href = url; a.download = `${name}.svb`; a.click();
    URL.revokeObjectURL(url);
  };

  const copyScript = () => navigator.clipboard.writeText(script);

  const TABS = [
    { id: "settings", label: "Settings", color: "#32d74b" },
    { id: "request",  label: "Request",  color: "#0a84ff" },
    { id: "keycheck", label: "Keycheck", color: "#ffd60a" },
    { id: "captures", label: "Captures", color: "#bf5af2" },
    { id: "preview",  label: "Preview",  color: "#ff6b35" },
  ];

  return (
    <div style={{ background: "#060810", height: "100vh", display: "flex", flexDirection: "column", fontFamily: "'IBM Plex Mono','JetBrains Mono',monospace", color: "#c8ccd4" }}>
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@300;400;500;600;700&family=Orbitron:wght@400;500;600;700;800;900&display=swap');
        *{box-sizing:border-box;margin:0;padding:0}
        ::-webkit-scrollbar{width:3px}::-webkit-scrollbar-track{background:#060810}::-webkit-scrollbar-thumb{background:#1a2235;border-radius:2px}
        button{transition:all .12s ease;font-family:inherit;cursor:pointer}button:hover{filter:brightness(1.15)}
        input:focus,textarea:focus,select:focus{outline:none;border-color:#32d74b44!important}
        select option{background:#0c1020}
      `}</style>

      {/* Header */}
      <header style={{ background: "linear-gradient(180deg,#0a0e18,#080c14)", borderBottom: "1px solid #12182a", padding: "6px 16px", display: "flex", alignItems: "center", gap: 14, flexShrink: 0 }}>
        <button onClick={onBack}
          style={{ display: "flex", alignItems: "center", gap: 6, background: "transparent", border: "1px solid #1a2540", borderRadius: 6, padding: "4px 10px", color: "#4a5568", fontSize: 9, letterSpacing: 1 }}>
          ← HUB
        </button>
        <div style={{ width: 1, height: 18, background: "#12182a" }} />
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <span style={{ fontSize: 16 }}>⚙</span>
          <h1 style={{ fontFamily: "'Orbitron'", fontSize: 15, fontWeight: 900, color: "#e5e5e7", letterSpacing: 3 }}>
            CONFIG<span style={{ color: "#bf5af2" }}>BUILDER</span>
          </h1>
          <span style={{ fontSize: 7, color: "#bf5af2", background: "#bf5af215", padding: "2px 6px", borderRadius: 3, letterSpacing: 1, fontWeight: 600 }}>OpenBullet / SilverBullet</span>
        </div>
        <div style={{ flex: 1 }} />
        <button onClick={copyScript}
          style={{ padding: "5px 12px", background: "#ff6b3512", border: "1px solid #ff6b3533", borderRadius: 6, color: "#ff6b35", fontSize: 9, letterSpacing: 1, fontWeight: 700 }}>
          COPY SCRIPT
        </button>
        <button onClick={download} disabled={!settings.Name}
          style={{ padding: "5px 12px", background: settings.Name ? "#bf5af2" : "#1a2540", border: "none", borderRadius: 6, color: settings.Name ? "#fff" : "#4a5568", fontSize: 9, letterSpacing: 1, fontWeight: 700 }}>
          ↓ EXPORT .SVB
        </button>
      </header>

      {/* Auto-detect bar */}
      <div style={{ background: "#080c14", borderBottom: "1px solid #12182a", padding: "8px 16px", flexShrink: 0 }}>
        <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
          <span style={{ fontSize: 8, color: "#bf5af2", letterSpacing: 1, fontWeight: 700, whiteSpace: "nowrap" }}>AUTO-DETECT</span>
          <div style={{ flex: 1, position: "relative" }}>
            <input value={detectUrl} onChange={e => setDetectUrl(e.target.value)}
              onKeyDown={e => e.key === "Enter" && autoDetect()}
              placeholder="https://sitio.com/login  — detecta formularios y endpoints automáticamente"
              style={{ width: "100%", background: "#060810", border: "1px solid #1a2540", borderRadius: 7, padding: "6px 10px", color: "#e5e5e7", fontSize: 10, fontFamily: "monospace" }} />
          </div>
          <button onClick={autoDetect} disabled={detecting || !detectUrl.trim()}
            style={{ padding: "6px 14px", background: detecting ? "#1a2540" : "#bf5af218", border: "1px solid #bf5af233", borderRadius: 7, color: detecting ? "#4a5568" : "#bf5af2", fontSize: 9, fontWeight: 700, cursor: detecting ? "wait" : "pointer", whiteSpace: "nowrap", letterSpacing: 1 }}>
            {detecting ? "◌ ANALIZANDO..." : "⚡ DETECTAR"}
          </button>
        </div>
        {detected && (
          <div style={{ marginTop: 8, background: detected.error ? "#ff2d5508" : detected.warn ? "#ffd60a08" : "#32d74b08", border: `1px solid ${detected.error ? "#ff2d5522" : detected.warn ? "#ffd60a22" : "#32d74b22"}`, borderRadius: 8, padding: "10px 14px" }}>
            {detected.error ? (
              <span style={{ fontSize: 9, color: "#ff2d55" }}>✕ {detected.error}</span>
            ) : (
              <div style={{ display: "flex", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
                <span style={{ fontSize: 8, padding: "2px 6px", borderRadius: 4, background: "#bf5af215", color: "#bf5af2", fontWeight: 700 }}>{detected.method}</span>
                <span style={{ fontSize: 9, color: "#e5e5e7", fontFamily: "monospace", wordBreak: "break-all", flex: 1 }}>{detected.url}</span>
                <span style={{ fontSize: 8, color: "#4a5568", whiteSpace: "nowrap" }}>{detected.contentType?.split("/").pop()}</span>
                <span style={{ fontSize: 8, color: detected.warn ? "#ffd60a" : "#32d74b" }}>{detected.note}</span>
                <button onClick={applyDetected}
                  style={{ padding: "5px 14px", background: "#bf5af2", border: "none", borderRadius: 6, color: "#fff", fontSize: 9, fontWeight: 700, letterSpacing: 1, cursor: "pointer", whiteSpace: "nowrap" }}>
                  APLICAR →
                </button>
                <button onClick={() => setDetected(null)}
                  style={{ background: "transparent", border: "none", color: "#3a4555", fontSize: 13, cursor: "pointer" }}>✕</button>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Tabs */}
      <div style={{ display: "flex", borderBottom: "1px solid #12182a", background: "#080c14", flexShrink: 0 }}>
        {TABS.map(t => (
          <button key={t.id} onClick={() => setTab(t.id)}
            style={{ padding: "7px 16px", background: "transparent", border: "none", borderBottom: tab === t.id ? `2px solid ${t.color}` : "2px solid transparent", color: tab === t.id ? t.color : "#4a5568", fontSize: 10, fontWeight: tab === t.id ? 700 : 400, letterSpacing: 0.5 }}>
            {t.label}
          </button>
        ))}
      </div>

      {/* Content */}
      <div style={{ flex: 1, overflow: "auto", padding: 16 }}>

        {/* ── SETTINGS ── */}
        {tab === "settings" && (
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12, maxWidth: 800 }}>
            <Card title="INFORMACIÓN" color="#32d74b">
              <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                <div><Label>NOMBRE DEL CONFIG</Label><Input value={settings.Name} onChange={v => setSett("Name", v)} placeholder="MiSitio" /></div>
                <div><Label>AUTOR</Label><Input value={settings.Author} onChange={v => setSett("Author", v)} placeholder="@username" /></div>
                <div><Label>WORDLIST FORMATO</Label><Input value={settings.AllowedWordlist1} onChange={v => setSett("AllowedWordlist1", v)} placeholder="Email:Password" /></div>
              </div>
            </Card>
            <Card title="BOT CONFIG" color="#32d74b">
              <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                <div><Label>BOTS SUGERIDOS</Label><Input type="number" value={settings.SuggestedBots} onChange={v => setSett("SuggestedBots", +v)} /></div>
                <div><Label>MAX CPM (0 = sin límite)</Label><Input type="number" value={settings.MaxCPM} onChange={v => setSett("MaxCPM", +v)} /></div>
                <div><Label>MAX REDIRECTS</Label><Input type="number" value={settings.MaxRedirects} onChange={v => setSett("MaxRedirects", +v)} /></div>
              </div>
            </Card>
            <Card title="COMPORTAMIENTO" color="#32d74b">
              <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                <Toggle label="Ignorar errores de respuesta" value={settings.IgnoreResponseErrors} onChange={v => setSett("IgnoreResponseErrors", v)} />
                <Toggle label="Aceptar certs inseguros" value={settings.AcceptInsecureCertificates} onChange={v => setSett("AcceptInsecureCertificates", v)} />
                <Toggle label="User-Agent aleatorio" value={settings.RandomUA} onChange={v => setSett("RandomUA", v)} />
                <Toggle label="Guardar hits en archivo" value={settings.SaveHitsToTextFile} onChange={v => setSett("SaveHitsToTextFile", v)} />
              </div>
            </Card>
            <Card title="OPCIONES" color="#32d74b">
              <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                <Toggle label="Solo SOCKS" value={settings.OnlySocks} onChange={v => setSett("OnlySocks", v)} />
                <Toggle label="Solo SSL" value={settings.OnlySsl} onChange={v => setSett("OnlySsl", v)} />
              </div>
            </Card>
            <div style={{ gridColumn: "1 / -1" }}>
              <ProxyPanel onProxiesChange={list => { setProxies(list); setProxyTypeState(getProxyType()); }} />
            </div>
          </div>
        )}

        {/* ── REQUEST ── */}
        {tab === "request" && (
          <div style={{ display: "flex", flexDirection: "column", gap: 12, maxWidth: 900 }}>
            <Card title="HTTP REQUEST" color="#0a84ff">
              <div style={{ display: "flex", gap: 8, marginBottom: 10 }}>
                <div style={{ width: 120 }}>
                  <Label>MÉTODO</Label>
                  <Select value={request.method} onChange={v => setReq("method", v)} options={METHODS} />
                </div>
                <div style={{ flex: 1 }}>
                  <Label>URL</Label>
                  <Input value={request.url} onChange={v => setReq("url", v)} placeholder="https://api.example.com/auth/login" />
                </div>
              </div>
              <div style={{ marginBottom: 10 }}>
                <Label>CONTENT-TYPE</Label>
                <Select value={request.contentType} onChange={v => setReq("contentType", v)}
                  options={["application/json", "application/x-www-form-urlencoded", "multipart/form-data", "text/plain"]} />
              </div>
              {(request.method !== "GET" && request.method !== "DELETE") && (
                <div>
                  <Label>BODY — usa {"<USER>"} y {"<PASS>"} como placeholders</Label>
                  <textarea value={request.body} onChange={e => setReq("body", e.target.value)} rows={5}
                    style={{ width: "100%", background: "#060810", border: "1px solid #1a2540", borderRadius: 6, padding: "8px", color: "#e5e5e7", fontSize: 11, fontFamily: "monospace", resize: "vertical" }} />
                </div>
              )}
            </Card>

            <Card title="HEADERS" color="#0a84ff">
              <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                {request.headers.map((h, i) => (
                  <div key={i} style={{ display: "flex", gap: 6, alignItems: "center" }}>
                    <Input value={h.key} onChange={v => setHeader(i, "key", v)} placeholder="Header-Name" style={{ flex: "0 0 200px" }} />
                    <Input value={h.value} onChange={v => setHeader(i, "value", v)} placeholder="value" style={{ flex: 1 }} />
                    {i < request.headers.length - 1 && (
                      <button onClick={() => setRequest(r => ({ ...r, headers: r.headers.filter((_, idx) => idx !== i) }))}
                        style={{ background: "#ff2d5512", border: "1px solid #ff2d5530", borderRadius: 5, padding: "4px 8px", color: "#ff2d55", fontSize: 10 }}>✕</button>
                    )}
                  </div>
                ))}
              </div>
              <div style={{ marginTop: 8, fontSize: 8, color: "#3a4555" }}>💡 La última fila vacía se descarta. Añade headers escribiendo en ella.</div>
            </Card>
          </div>
        )}

        {/* ── KEYCHECK ── */}
        {tab === "keycheck" && (
          <div style={{ display: "flex", flexDirection: "column", gap: 12, maxWidth: 800 }}>
            {keychecks.map((kc, i) => (
              <Card key={i} title={`KEYCHAIN ${i + 1} — ${kc.result}`} color={kc.result === "Success" ? "#32d74b" : kc.result === "Failure" ? "#ff2d55" : "#ffd60a"}>
                <div style={{ display: "flex", gap: 8, marginBottom: 10 }}>
                  <div style={{ flex: 1 }}>
                    <Label>RESULTADO</Label>
                    <Select value={kc.result} onChange={v => setKC(i, "result", v)} options={KEYCHAIN_RESULTS} />
                  </div>
                  <div style={{ flex: 1 }}>
                    <Label>LÓGICA</Label>
                    <Select value={kc.logic} onChange={v => setKC(i, "logic", v)} options={["OR", "AND"]} />
                  </div>
                  {keychecks.length > 1 && (
                    <button onClick={() => removeKC(i)}
                      style={{ alignSelf: "flex-end", background: "#ff2d5512", border: "1px solid #ff2d5530", borderRadius: 6, padding: "6px 10px", color: "#ff2d55", fontSize: 10 }}>✕</button>
                  )}
                </div>
                <Label>KEYWORDS (una por campo)</Label>
                <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
                  {kc.keys.map((k, j) => (
                    <div key={j} style={{ display: "flex", gap: 6 }}>
                      <Input value={k} onChange={v => setKCKey(i, j, v)} placeholder={`Keyword ${j + 1}...`} />
                      {j < kc.keys.length - 1 && (
                        <button onClick={() => setKeychecks(kcs => kcs.map((ckc, idx) => idx !== i ? ckc : { ...ckc, keys: ckc.keys.filter((_, ki) => ki !== j) }))}
                          style={{ background: "transparent", border: "1px solid #1a2540", borderRadius: 5, padding: "4px 8px", color: "#4a5568", fontSize: 10 }}>✕</button>
                      )}
                    </div>
                  ))}
                </div>
              </Card>
            ))}
            <button onClick={addKC}
              style={{ padding: "10px", background: "#ffd60a08", border: "1px dashed #ffd60a30", borderRadius: 8, color: "#ffd60a", fontSize: 10, letterSpacing: 1, fontWeight: 600 }}>
              + AGREGAR KEYCHAIN
            </button>
          </div>
        )}

        {/* ── CAPTURES ── */}
        {tab === "captures" && (
          <div style={{ display: "flex", flexDirection: "column", gap: 12, maxWidth: 800 }}>
            <div style={{ fontSize: 9, color: "#4a5568", background: "#0a0e18", border: "1px solid #12182a", borderRadius: 8, padding: "8px 12px", marginBottom: 4 }}>
              💡 Usa LR para extraer entre dos strings, JSON para campos JSON, REGEX para patrones. {"<SOURCE>"} = body de la respuesta.
            </div>
            {parses.map((p, i) => (
              <Card key={i} title={`CAPTURE ${i + 1}${p.name ? ` — ${p.name}` : ""}`} color="#bf5af2">
                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr auto", gap: 8, marginBottom: 8 }}>
                  <div><Label>NOMBRE (CAP)</Label><Input value={p.name} onChange={v => setParse(i, "name", v)} placeholder="username" /></div>
                  <div><Label>MODO</Label><Select value={p.mode} onChange={v => setParse(i, "mode", v)} options={PARSE_MODES} /></div>
                  <div style={{ display: "flex", alignItems: "flex-end", paddingBottom: 2 }}>
                    <Toggle label="Create Empty" value={p.createEmpty} onChange={v => setParse(i, "createEmpty", v)} />
                  </div>
                  {parses.length > 1 && (
                    <button onClick={() => removeParse(i)} style={{ alignSelf: "flex-end", background: "#ff2d5512", border: "1px solid #ff2d5530", borderRadius: 6, padding: "6px 8px", color: "#ff2d55", fontSize: 10 }}>✕</button>
                  )}
                </div>
                {p.mode === "LR" && (
                  <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8 }}>
                    <div><Label>LEFT STRING</Label><Input value={p.left} onChange={v => setParse(i, "left", v)} placeholder='\"field\":\"' /></div>
                    <div><Label>RIGHT STRING</Label><Input value={p.right} onChange={v => setParse(i, "right", v)} placeholder='",' /></div>
                  </div>
                )}
                {p.mode === "JSON" && (
                  <div><Label>JSON KEY</Label><Input value={p.left} onChange={v => setParse(i, "left", v)} placeholder="field_name" /></div>
                )}
                {p.mode === "REGEX" && (
                  <div><Label>PATRÓN REGEX</Label><Input value={p.left} onChange={v => setParse(i, "left", v)} placeholder={'"token":"([^"]+)"'} /></div>
                )}
              </Card>
            ))}
            <button onClick={addParse}
              style={{ padding: "10px", background: "#bf5af208", border: "1px dashed #bf5af230", borderRadius: 8, color: "#bf5af2", fontSize: 10, letterSpacing: 1, fontWeight: 600 }}>
              + AGREGAR CAPTURE
            </button>
          </div>
        )}

        {/* ── PREVIEW ── */}
        {tab === "preview" && (
          <div style={{ display: "flex", gap: 12, height: "100%" }}>
            {/* Script preview */}
            <div style={{ flex: 1, display: "flex", flexDirection: "column", gap: 8 }}>
              <div style={{ fontSize: 9, color: "#ff6b35", letterSpacing: 2, fontWeight: 700 }}>[SCRIPT]</div>
              <pre style={{ flex: 1, background: "#04060c", border: "1px solid #12182a", borderRadius: 8, padding: 14, fontSize: 10, color: "#32d74b", fontFamily: "monospace", overflowY: "auto", whiteSpace: "pre-wrap", lineHeight: 1.8 }}>
                {script || "— Configura el request y keychecks para ver el script —"}
              </pre>
            </div>
            {/* Settings preview */}
            <div style={{ width: 320, display: "flex", flexDirection: "column", gap: 8 }}>
              <div style={{ fontSize: 9, color: "#ff6b35", letterSpacing: 2, fontWeight: 700 }}>[SETTINGS]</div>
              <pre style={{ flex: 1, background: "#04060c", border: "1px solid #12182a", borderRadius: 8, padding: 14, fontSize: 9, color: "#8e8e93", fontFamily: "monospace", overflowY: "auto", whiteSpace: "pre-wrap", lineHeight: 1.7 }}>
                {JSON.stringify({ ...DEFAULT_SETTINGS, ...settings, LastModified: new Date().toISOString() }, null, 2)}
              </pre>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
