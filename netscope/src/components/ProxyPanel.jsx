import { useState, useEffect, useRef } from "react";
import {
  getProxies, getProxyType, setProxyType,
  addProxiesFromText, removeProxy, clearProxies, exportProxiesTxt,
  setProxies as storeSetProxies,
} from "../utils/proxyStore.js";

const TYPES = ["HTTP", "SOCKS4", "SOCKS5"];

// TheSpeedX public proxy lists (raw GitHub — CORS open)
const SOURCES = [
  { label: "HTTP",   type: "HTTP",   url: "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt" },
  { label: "SOCKS4", type: "SOCKS4", url: "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks4.txt" },
  { label: "SOCKS5", type: "SOCKS5", url: "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt" },
];

// Test a proxy by trying to fetch a known URL through allorigins using the proxy as a target check.
// Since browsers can't open raw TCP sockets, we verify the proxy is reachable via a CORS proxy HEAD
// request to the proxy's host:port endpoint. Dead proxies return connection errors or timeouts.
async function testProxy(proxy, timeoutMs = 6000) {
  const target = `http://${proxy.host}:${proxy.port}`;
  const probeUrl = `https://api.allorigins.win/get?url=${encodeURIComponent(target)}`;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(probeUrl, { signal: ctrl.signal });
    clearTimeout(timer);
    if (!res.ok) return false;
    const data = await res.json();
    // allorigins returns http_code 0 or null when the upstream is unreachable
    const code = data?.status?.http_code;
    return code !== null && code !== 0 && code !== undefined;
  } catch {
    clearTimeout(timer);
    return false;
  }
}

export default function ProxyPanel({ onProxiesChange }) {
  const [proxies, setProxies]     = useState(() => getProxies());
  const [type, setType]           = useState(() => getProxyType());
  const [input, setInput]         = useState("");
  const [notice, setNotice]       = useState(null);
  const [open, setOpen]           = useState(false);
  const [showAll, setShowAll]     = useState(false);
  const [fetching, setFetching]   = useState(null);  // label of source being fetched
  const [testing, setTesting]     = useState(false);
  const [testProgress, setTestProgress] = useState({ done: 0, total: 0, alive: 0 });
  const stopTestRef = useRef(false);

  const flash = (msg, ok = true) => {
    setNotice({ msg, ok });
    setTimeout(() => setNotice(null), 3000);
  };

  const refresh = (list) => {
    const updated = list || getProxies();
    setProxies(updated);
    onProxiesChange?.(updated);
  };

  const handleAdd = () => {
    if (!input.trim()) return;
    const { added, total } = addProxiesFromText(input);
    setInput("");
    refresh();
    if (added === 0) flash("Sin proxies nuevos (ya existían o formato inválido)", false);
    else flash(`+${added} proxies — total: ${total}`);
  };

  const handleClear = () => {
    clearProxies();
    refresh([]);
    flash("Lista limpiada");
  };

  const handleRemove = (raw) => {
    const list = removeProxy(raw);
    refresh(list);
  };

  const handleTypeChange = (t) => {
    setType(t);
    setProxyType(t);
    onProxiesChange?.(getProxies());
  };

  const fetchSource = async (src) => {
    setFetching(src.label);
    try {
      const res = await fetch(src.url);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const text = await res.text();
      const { added, total } = addProxiesFromText(text);
      // auto-switch type to match fetched list
      handleTypeChange(src.type);
      refresh();
      flash(`${src.label}: +${added} proxies — total: ${total}`);
    } catch (e) {
      flash(`Error al obtener ${src.label}: ${e.message}`, false);
    } finally {
      setFetching(null);
    }
  };

  const runTest = async () => {
    const list = getProxies();
    if (!list.length) return;
    setTesting(true);
    stopTestRef.current = false;
    setTestProgress({ done: 0, total: list.length, alive: 0 });

    // test in batches of 10 concurrently
    const BATCH = 10;
    const alive = [];
    let done = 0;

    for (let i = 0; i < list.length; i += BATCH) {
      if (stopTestRef.current) break;
      const batch = list.slice(i, i + BATCH);
      const results = await Promise.all(batch.map(p => testProxy(p)));
      results.forEach((ok, j) => {
        if (ok) alive.push(batch[j]);
        done++;
      });
      setTestProgress({ done, total: list.length, alive: alive.length });
    }

    if (!stopTestRef.current) {
      storeSetProxies(alive);
      refresh(alive);
      flash(`Test completado: ${alive.length} vivos de ${list.length} — ${list.length - alive.length} eliminados`);
    }
    setTesting(false);
  };

  const stopTest = () => { stopTestRef.current = true; };

  const visible = showAll ? proxies : proxies.slice(0, 5);

  return (
    <div style={{ background: "#0a0e18", border: "1px solid #12182a", borderRadius: 10, overflow: "hidden", marginBottom: 12 }}>
      {/* Header / toggle */}
      <button onClick={() => setOpen(o => !o)}
        style={{ width: "100%", display: "flex", alignItems: "center", justifyContent: "space-between", padding: "9px 14px", background: "transparent", border: "none", cursor: "pointer", fontFamily: "inherit" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <span style={{ fontSize: 9, color: "#bf5af2", letterSpacing: 2, fontWeight: 700 }}>PROXIES</span>
          <span style={{
            fontSize: 8, padding: "1px 6px", borderRadius: 3,
            background: proxies.length ? "#bf5af215" : "#1a2540",
            color: proxies.length ? "#bf5af2" : "#4a5568", fontWeight: 600,
          }}>
            {proxies.length} cargados
          </span>
          <span style={{ fontSize: 8, padding: "1px 6px", borderRadius: 3, background: "#1a2540", color: "#4a5568" }}>{type}</span>
        </div>
        <span style={{ fontSize: 10, color: "#3a4555" }}>{open ? "▲" : "▼"}</span>
      </button>

      {open && (
        <div style={{ padding: "0 14px 14px", borderTop: "1px solid #0e1424" }}>

          {/* Type selector */}
          <div style={{ display: "flex", gap: 4, marginTop: 10, marginBottom: 10 }}>
            {TYPES.map(t => (
              <button key={t} onClick={() => handleTypeChange(t)}
                style={{ flex: 1, padding: "5px 0", background: type === t ? "#bf5af215" : "transparent", border: `1px solid ${type === t ? "#bf5af244" : "#1a2540"}`, borderRadius: 6, color: type === t ? "#bf5af2" : "#4a5568", fontSize: 9, fontWeight: 700, letterSpacing: 1 }}>
                {t}
              </button>
            ))}
          </div>

          {/* Fetch from public sources */}
          <div style={{ marginBottom: 10 }}>
            <div style={{ fontSize: 8, color: "#3a4555", letterSpacing: 1, marginBottom: 5 }}>DESCARGAR LISTA PÚBLICA (TheSpeedX)</div>
            <div style={{ display: "flex", gap: 4 }}>
              {SOURCES.map(src => (
                <button key={src.label} onClick={() => fetchSource(src)} disabled={!!fetching || testing}
                  style={{ flex: 1, padding: "7px 0", background: fetching === src.label ? "#bf5af220" : "#bf5af20a", border: "1px solid #bf5af230", borderRadius: 6, color: fetching === src.label ? "#bf5af2" : "#8e8e93", fontSize: 9, fontWeight: 700, letterSpacing: 0.5, cursor: fetching || testing ? "wait" : "pointer" }}>
                  {fetching === src.label ? "↓..." : `↓ ${src.label}`}
                </button>
              ))}
            </div>
          </div>

          {/* Manual input */}
          <textarea value={input} onChange={e => setInput(e.target.value)}
            placeholder={"174.138.165.130:8889\n91.108.4.50:1080:user:pass\n..."}
            rows={3}
            style={{ width: "100%", background: "#060810", border: "1px solid #1a2540", borderRadius: 6, padding: "8px", color: "#e5e5e7", fontSize: 10, fontFamily: "monospace", resize: "vertical", lineHeight: 1.6 }}
          />

          {/* Actions row */}
          <div style={{ display: "flex", gap: 5, marginTop: 6, flexWrap: "wrap" }}>
            <button onClick={handleAdd} disabled={!input.trim()}
              style={{ flex: 1, minWidth: 90, padding: "7px 0", background: "#bf5af212", border: "1px solid #bf5af233", borderRadius: 6, color: "#bf5af2", fontSize: 9, fontWeight: 700, letterSpacing: 1 }}>
              + AGREGAR
            </button>
            {proxies.length > 0 && !testing && (
              <button onClick={runTest} disabled={!!fetching}
                style={{ flex: 1, minWidth: 90, padding: "7px 0", background: "#0a84ff12", border: "1px solid #0a84ff33", borderRadius: 6, color: "#0a84ff", fontSize: 9, fontWeight: 700, letterSpacing: 1 }}>
                TESTEAR
              </button>
            )}
            {testing && (
              <button onClick={stopTest}
                style={{ flex: 1, minWidth: 90, padding: "7px 0", background: "#ff2d5512", border: "1px solid #ff2d5533", borderRadius: 6, color: "#ff2d55", fontSize: 9, fontWeight: 700 }}>
                ■ DETENER
              </button>
            )}
            {proxies.length > 0 && (
              <>
                <button onClick={exportProxiesTxt}
                  style={{ padding: "7px 12px", background: "transparent", border: "1px solid #1a2540", borderRadius: 6, color: "#4a5568", fontSize: 9, fontWeight: 600 }}>
                  ↓ TXT
                </button>
                <button onClick={handleClear} disabled={testing}
                  style={{ padding: "7px 12px", background: "transparent", border: "1px solid #ff2d5522", borderRadius: 6, color: "#ff2d55", fontSize: 9, fontWeight: 600 }}>
                  LIMPIAR
                </button>
              </>
            )}
          </div>

          {/* Test progress bar */}
          {testing && (
            <div style={{ marginTop: 8 }}>
              <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 3 }}>
                <span style={{ fontSize: 8, color: "#4a5568" }}>Testeando... {testProgress.done}/{testProgress.total}</span>
                <span style={{ fontSize: 8, color: "#32d74b" }}>{testProgress.alive} vivos</span>
              </div>
              <div style={{ height: 4, background: "#0e1424", borderRadius: 2, overflow: "hidden" }}>
                <div style={{ width: `${testProgress.total ? (testProgress.done / testProgress.total) * 100 : 0}%`, height: "100%", background: "#0a84ff", borderRadius: 2, transition: "width .2s" }} />
              </div>
            </div>
          )}

          {/* Notice */}
          {notice && (
            <div style={{ marginTop: 6, padding: "5px 8px", background: notice.ok ? "#32d74b10" : "#ff2d5510", border: `1px solid ${notice.ok ? "#32d74b30" : "#ff2d5530"}`, borderRadius: 5, fontSize: 9, color: notice.ok ? "#32d74b" : "#ff2d55" }}>
              {notice.msg}
            </div>
          )}

          {/* Proxy list */}
          {proxies.length > 0 && (
            <div style={{ marginTop: 10 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 5 }}>
                <span style={{ fontSize: 8, color: "#3a4555", letterSpacing: 1 }}>LISTA ({proxies.length})</span>
                {proxies.length > 5 && (
                  <button onClick={() => setShowAll(s => !s)}
                    style={{ background: "transparent", border: "none", color: "#4a5568", fontSize: 8, cursor: "pointer" }}>
                    {showAll ? "ver menos ▲" : "ver todos ▼"}
                  </button>
                )}
              </div>
              <div style={{ maxHeight: showAll ? 260 : "auto", overflowY: showAll ? "auto" : "visible" }}>
                {visible.map((p, i) => (
                  <div key={p.raw + i} style={{ display: "flex", alignItems: "center", justifyContent: "space-between", padding: "4px 6px", borderRadius: 4, background: "#060810", marginBottom: 2 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                      <span style={{ width: 5, height: 5, borderRadius: "50%", background: "#bf5af2", flexShrink: 0 }} />
                      <span style={{ fontSize: 9, color: "#c8ccd4", fontFamily: "monospace" }}>{p.host}:{p.port}</span>
                      {p.user && <span style={{ fontSize: 8, color: "#4a5568" }}>🔑</span>}
                    </div>
                    <button onClick={() => handleRemove(p.raw)} disabled={testing}
                      style={{ background: "transparent", border: "none", color: "#3a4555", fontSize: 11, cursor: "pointer", lineHeight: 1, padding: "0 2px" }}>
                      ✕
                    </button>
                  </div>
                ))}
                {!showAll && proxies.length > 5 && (
                  <div style={{ fontSize: 8, color: "#3a4555", padding: "3px 6px" }}>+{proxies.length - 5} más...</div>
                )}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
