import { COUNTRIES, PORTS, BANNERS, ORGS, DEVS, CVE_DB } from "../data/datasets.js";
import { rng, ipSeed } from "./helpers.js";

export function genDevice(ip) {
  const r = rng(ipSeed(ip));
  const ckeys = Object.keys(COUNTRIES);
  const wts = ckeys.map(k => COUNTRIES[k].w);
  const tot = wts.reduce((a, b) => a + b, 0);
  let pick = r() * tot, acc = 0, cc = "US";
  for (let i = 0; i < ckeys.length; i++) { acc += wts[i]; if (pick <= acc) { cc = ckeys[i]; break; } }
  const c = COUNTRIES[cc];

  const pks = Object.keys(PORTS).map(Number).sort(() => r() - 0.5);
  const np = Math.floor(r() * 6) + 2;
  const open = pks.slice(0, np).map(p => {
    const info = PORTS[p]; const bl = BANNERS[p];
    return { port: p, ...info, banner: bl ? bl[Math.floor(r() * bl.length)] : `${info.n} service active` };
  }).sort((a, b) => a.port - b.port);

  const dev = DEVS[Math.floor(r() * DEVS.length)];
  const os = dev.os[Math.floor(r() * dev.os.length)];
  const org = ORGS[Math.floor(r() * ORGS.length)];
  const crit = open.filter(p => p.r === "critical").length;
  const hi = open.filter(p => p.r === "high").length;
  const score = Math.max(0, Math.min(100, 100 - crit * 22 - hi * 12 - open.filter(p => p.r === "medium").length * 5));

  const vulns = [];
  if (crit + hi > 0) {
    const nv = Math.min(crit + hi, Math.floor(r() * 4) + 1);
    const sv = [...CVE_DB].sort(() => r() - 0.5);
    for (let i = 0; i < nv && i < sv.length; i++) vulns.push(sv[i]);
  }

  const lat = c.lat + (r() - 0.5) * 6;
  const lng = c.lng + (r() - 0.5) * 10;
  const uptime = Math.floor(r() * 365) + "d " + Math.floor(r() * 24) + "h";
  const ssl = open.some(p => p.port === 443 || p.port === 8443)
    ? { grade: ["A+","A","B","C","F"][Math.floor(r() * 5)], expires: new Date(Date.now() + r() * 365 * 864e5).toISOString().split("T")[0] }
    : null;
  const honeypot = r() > 0.92;
  const lastSeen = new Date(Date.now() - Math.floor(r() * 864e5 * 5));

  return { ip, cc, country: c.n, lat, lng, open, dev: { type: dev.t, icon: dev.i, os }, org, score, vulns, ssl, honeypot, uptime, lastSeen, ts: Date.now() };
}
