export function rng(s) {
  let h = s;
  return () => {
    h = Math.imul(h ^ (h >>> 16), 2246822507);
    h = Math.imul(h ^ (h >>> 13), 3266489909);
    h ^= h >>> 16;
    return (h >>> 0) / 4294967296;
  };
}

export function ipSeed(ip) {
  let h = 0;
  for (let i = 0; i < ip.length; i++) { h = (h << 5) - h + ip.charCodeAt(i); h |= 0; }
  return Math.abs(h) || 1;
}

export function randIP() {
  const f = [1,8,13,23,31,45,52,64,72,88,91,103,104,128,142,151,162,172,185,192,203,212,216,220];
  return `${f[Math.floor(Math.random()*f.length)]}.${Math.floor(Math.random()*256)}.${Math.floor(Math.random()*256)}.${Math.floor(Math.random()*254)+1}`;
}

export function isValid(ip) {
  const p = ip.split(".");
  return p.length === 4 && p.every(s => { const n = +s; return !isNaN(n) && n >= 0 && n <= 255 && String(n) === s; });
}

export const rc = r =>
  r === "critical" || r === "CRITICAL" ? "#ff2d55" :
  r === "high"     || r === "HIGH"     ? "#ff6b35" :
  r === "medium"   || r === "MEDIUM"   ? "#ffd60a" : "#32d74b";

export const sc = s => s >= 70 ? "#32d74b" : s >= 40 ? "#ffd60a" : "#ff2d55";

export const catColor = c => ({
  web:"#0a84ff", db:"#ff2d55", remote:"#ff6b35", mail:"#ffd60a",
  infra:"#32d74b", file:"#bf5af2", ics:"#ff375f", iot:"#64d2ff", transfer:"#ff9f0a",
}[c] || "#8e8e93");
