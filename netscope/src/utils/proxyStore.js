const KEY = "ns_proxies";
const KEY_TYPE = "ns_proxy_type";

export function parseProxyLine(raw) {
  let line = raw.trim();
  if (!line || line.startsWith("#")) return null;
  // strip protocol prefix
  line = line.replace(/^(https?|socks[45]):\/\//i, "");
  const parts = line.split(":");
  if (parts.length < 2) return null;
  const host = parts[0];
  const port = parts[1];
  if (!host || !port || isNaN(Number(port))) return null;
  return {
    host,
    port,
    user: parts[2] || null,
    pass: parts[3] || null,
    raw: parts.slice(0, parts[2] ? (parts[3] ? 4 : 3) : 2).join(":"),
  };
}

export function getProxies() {
  try { return JSON.parse(localStorage.getItem(KEY) || "[]"); }
  catch { return []; }
}

export function getProxyType() {
  return localStorage.getItem(KEY_TYPE) || "HTTP";
}

export function setProxyType(type) {
  localStorage.setItem(KEY_TYPE, type);
}

export function addProxiesFromText(text) {
  const existing = getProxies();
  const existingSet = new Set(existing.map(p => p.raw));
  const parsed = text
    .split(/[\n\r,;]+/)
    .map(parseProxyLine)
    .filter(p => p && !existingSet.has(p.raw));
  const merged = [...existing, ...parsed];
  localStorage.setItem(KEY, JSON.stringify(merged));
  return { added: parsed.length, total: merged.length };
}

export function removeProxy(raw) {
  const list = getProxies().filter(p => p.raw !== raw);
  localStorage.setItem(KEY, JSON.stringify(list));
  return list;
}

export function setProxies(list) {
  localStorage.setItem(KEY, JSON.stringify(list));
}

export function clearProxies() {
  localStorage.removeItem(KEY);
}

export function exportProxiesTxt() {
  const proxies = getProxies();
  if (!proxies.length) return;
  const blob = new Blob([proxies.map(p => p.raw).join("\n")], { type: "text/plain" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url; a.download = "proxies.txt"; a.click();
  URL.revokeObjectURL(url);
}
