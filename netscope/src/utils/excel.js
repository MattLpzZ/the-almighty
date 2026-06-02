import * as XLSX from "xlsx";

// ── Helpers ──────────────────────────────────────────────────────────────────
function autoWidth(ws) {
  const data = XLSX.utils.sheet_to_json(ws, { header: 1 });
  const cols = (data[0] || []).map((_, ci) => ({
    wch: Math.max(...data.map(r => (r[ci] ? String(r[ci]).length : 8)), 10),
  }));
  ws["!cols"] = cols;
}

function buildSheet(rows) {
  const ws = XLSX.utils.aoa_to_sheet(rows);
  autoWidth(ws);
  return ws;
}

// ── NetScope export ───────────────────────────────────────────────────────────
// Genera un .xlsx con 3 hojas: Hosts, Vulnerabilidades, Puertos
export function exportNetScopeXLSX(devices) {
  if (!devices.length) return;
  const wb = XLSX.utils.book_new();

  // Hoja 1 — Hosts
  const hosts = [
    ["IP", "País", "Código", "Score", "Tipo", "OS", "Organización", "Puertos abiertos", "CVEs", "Honeypot", "SSL Grade", "Uptime", "Último visto"],
    ...devices.map(d => [
      d.ip, d.country, d.cc, d.score, d.dev.type, d.dev.os, d.org,
      d.open.length, d.vulns.length,
      d.honeypot ? "SÍ" : "NO",
      d.ssl?.grade || "—",
      d.uptime,
      d.lastSeen instanceof Date ? d.lastSeen.toLocaleDateString() : String(d.lastSeen),
    ]),
  ];
  XLSX.utils.book_append_sheet(wb, buildSheet(hosts), "Hosts");

  // Hoja 2 — Vulnerabilidades
  const allVulns = devices.flatMap(d => d.vulns.map(v => ({ ...v, ip: d.ip })));
  const vulns = [
    ["IP", "CVE ID", "Nombre", "Severidad", "CVSS Score", "Descripción"],
    ...allVulns.sort((a, b) => b.s - a.s).map(v => [v.ip, v.id, v.name, v.sev, v.s, v.desc]),
  ];
  XLSX.utils.book_append_sheet(wb, buildSheet(vulns), "Vulnerabilidades");

  // Hoja 3 — Puertos
  const ports = [
    ["IP", "Puerto", "Servicio", "Riesgo", "Categoría", "Banner"],
    ...devices.flatMap(d => d.open.map(p => [d.ip, p.port, p.n, p.r, p.cat, p.banner])),
  ];
  XLSX.utils.book_append_sheet(wb, buildSheet(ports), "Puertos");

  XLSX.writeFile(wb, `netscope-scan-${Date.now()}.xlsx`);
}

// ── Web Recon export ──────────────────────────────────────────────────────────
// Genera un .xlsx con hojas por categoría de resultados
export function exportReconXLSX(results) {
  const wb = XLSX.utils.book_new();
  const ts = new Date().toLocaleString();

  // Hoja 1 — Resumen
  const accessFiles = (results.files || []).filter(f => f.accessible);
  const critFiles = accessFiles.filter(f => f.risk === "critical");
  const summary = [
    ["Campo", "Valor"],
    ["Target", results.domain],
    ["Fecha", ts],
    ["Páginas crawleadas", results.deepCrawl?.pagesVisited || 1],
    ["Subdominios encontrados", results.subdomains.length],
    ["Links internos", results.internalLinks.length],
    ["Links externos", results.externalLinks.length],
    ["Emails", results.emails.length],
    ["Archivos detectados en páginas", (results.fileLinks || []).length],
    ["Rutas accesibles (File Hunter)", accessFiles.length],
    ["Rutas CRÍTICAS accesibles", critFiles.length],
    ["Tech Stack", results.techs.join(", ")],
    ["Robots.txt", results.robots?.found ? "Encontrado" : "No encontrado"],
  ];
  XLSX.utils.book_append_sheet(wb, buildSheet(summary), "Resumen");

  // Hoja 2 — Subdominios
  if (results.subdomains.length) {
    XLSX.utils.book_append_sheet(wb, buildSheet([
      ["Subdominio"],
      ...results.subdomains.map(s => [s]),
    ]), "Subdominios");
  }

  // Hoja 3 — File Hunter (todas las rutas, no solo las accesibles)
  if ((results.files || []).length) {
    XLSX.utils.book_append_sheet(wb, buildSheet([
      ["Ruta", "HTTP Code", "Riesgo", "Descripción", "Accesible", "Tamaño (bytes)"],
      ...results.files.map(f => [f.path, f.httpCode || 0, f.risk, f.desc, f.accessible ? "SÍ" : "NO", f.size || 0]),
    ]), "File Hunter");
  }

  // Hoja 4 — Archivos detectados en páginas
  if ((results.fileLinks || []).length) {
    XLSX.utils.book_append_sheet(wb, buildSheet([
      ["URL", "Tipo"],
      ...results.fileLinks.map(f => [f.url, f.type]),
    ]), "Archivos en páginas");
  }

  // Hoja 5 — Emails
  if (results.emails.length) {
    XLSX.utils.book_append_sheet(wb, buildSheet([
      ["Email"],
      ...results.emails.map(e => [e]),
    ]), "Emails");
  }

  // Hoja 6 — Páginas (Deep Crawl)
  if (results.deepCrawl?.pages?.length) {
    XLSX.utils.book_append_sheet(wb, buildSheet([
      ["URL", "Profundidad", "Título", "Descripción", "Emails", "Links int.", "Links ext.", "Tech"],
      ...results.deepCrawl.pages.map(p => [
        p.url, p.depth, p.title || "", p.description || "",
        (p.emails || []).join("; "), (p.internalLinks || []).length, (p.externalLinks || []).length,
        (p.techs || []).join(", "),
      ]),
    ]), "Páginas crawleadas");
  }

  // Hoja 7 — Links internos
  if (results.internalLinks.length) {
    XLSX.utils.book_append_sheet(wb, buildSheet([
      ["URL"],
      ...results.internalLinks.map(l => [l]),
    ]), "Links internos");
  }

  // Hoja 8 — Links externos
  if (results.externalLinks.length) {
    XLSX.utils.book_append_sheet(wb, buildSheet([
      ["URL"],
      ...results.externalLinks.map(l => [l]),
    ]), "Links externos");
  }

  // Hoja 9 — Custom paths
  if ((results.customPaths || []).length) {
    XLSX.utils.book_append_sheet(wb, buildSheet([
      ["Ruta", "HTTP Code", "Accesible", "Tamaño"],
      ...results.customPaths.map(f => [f.path, f.httpCode, f.accessible ? "SÍ" : "NO", f.size]),
    ]), "Rutas Custom");
  }

  XLSX.writeFile(wb, `recon-${results.domain}-${Date.now()}.xlsx`);
}
