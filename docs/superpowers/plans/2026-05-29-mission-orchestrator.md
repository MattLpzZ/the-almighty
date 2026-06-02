# H4CK-OS Mission Orchestrator Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Construir un panel MISSION que toma un target externo (IP o dominio) + instrucción opcional y ejecuta automáticamente un pipeline completo de reconocimiento/auditoría, adaptándose a lo que encuentra, y genera un reporte profesional descargable.

**Architecture:** Pipeline de 6 fases en el backend (FastAPI SSE) — OSINT → DNS/Subdomains → Port Analysis → Web → Vulns → Report. Cada fase emite eventos SSE al frontend en tiempo real. La fase siguiente se determina por los resultados de la anterior (reglas de adaptación). El frontend es un panel nuevo en H4CK-OS que muestra el progreso en vivo y el reporte final. Todo se guarda en VaultOB2.

**Tech Stack:** FastAPI + SSE + asyncio (backend), React 18 + Vite (frontend), requests/aiohttp para APIs OSINT (Shodan InternetDB, ipinfo, AlienVault OTX, crt.sh, Cloudflare DoH, NVD), fpdf2 + python-docx (reportes).

---

## File Map

| Archivo | Op | Responsabilidad |
|---------|----|-----------------|
| `core/server.py` | Modify | Añadir endpoint `POST /api/mission/start` con pipeline SSE completo |
| `netscope/src/pages/MissionPanel.jsx` | Create | UI del panel Mission: input, fases, terminal, reporte |
| `netscope/src/App.jsx` | Modify | Añadir `page === "mission"` → `<MissionPanel>` |
| `netscope/src/OSShell.jsx` | Modify | Añadir entrada MISSION al array PAGES del sidebar |

---

## Task 1: Backend — Pydantic model + ruta base

**Files:**
- Modify: `c:\Users\MattLpzZ\Downloads\REPOSITORIOS\H4CK-OS\core\server.py`

- [ ] **Step 1: Añadir modelo `MissionRequest` junto a los otros Pydantic models**

Buscar `class VaultSaveBody` y añadir ANTES:

```python
class MissionRequest(BaseModel):
    target: str           # IP o dominio
    instruction: str = "" # instrucción opcional del usuario
    model: str = ""       # modelo LLM para el reporte (opcional)
```

- [ ] **Step 2: Añadir helper `_resolve_target` después de `_infer_category`**

```python
def _resolve_target(target: str) -> dict:
    """Return {ip, domain, is_ip} for any target string."""
    target = target.strip().rstrip("/")
    # Strip protocol
    for prefix in ("https://", "http://"):
        if target.startswith(prefix):
            target = target[len(prefix):]
    # Strip path
    target = target.split("/")[0]
    # Is it an IP?
    import ipaddress
    try:
        ipaddress.ip_address(target)
        return {"ip": target, "domain": None, "is_ip": True, "display": target}
    except ValueError:
        return {"ip": None, "domain": target, "is_ip": False, "display": target}
```

- [ ] **Step 3: Verificar hot-reload sin errores**

```
docker compose -f "c:/Users/MattLpzZ/Downloads/REPOSITORIOS/H4CK-OS/docker-compose.yml" logs core --tail=5
```
Expected: `Application startup complete.`

---

## Task 2: Backend — Fase 1: OSINT (IP + Dominio)

**Files:**
- Modify: `c:\Users\MattLpzZ\Downloads\REPOSITORIOS\H4CK-OS\core\server.py`

- [ ] **Step 1: Añadir helper `_osint_ip` después de `_resolve_target`**

```python
def _osint_ip(ip: str) -> dict:
    """Query Shodan InternetDB + ipinfo + AlienVault OTX for an IP."""
    import requests as rq
    result = {"ip": ip, "ports": [], "vulns": [], "cpes": [], "hostnames": [],
              "tags": [], "org": "", "country": "", "city": "", "lat": 0, "lng": 0,
              "asn": "", "pulses": 0}
    # Shodan InternetDB
    try:
        r = rq.get(f"https://internetdb.shodan.io/{ip}", timeout=10)
        if r.status_code == 200:
            d = r.json()
            result["ports"]     = d.get("ports", [])
            result["vulns"]     = d.get("vulns", [])
            result["cpes"]      = d.get("cpes", [])
            result["hostnames"] = d.get("hostnames", [])
            result["tags"]      = d.get("tags", [])
    except Exception:
        pass
    # ipinfo
    try:
        r = rq.get(f"https://ipinfo.io/{ip}/json", timeout=10)
        if r.status_code == 200:
            d = r.json()
            if not d.get("bogon"):
                result["org"]     = d.get("org", "").split(" ", 1)[-1]
                result["country"] = d.get("country", "")
                result["city"]    = d.get("city", "")
                loc = d.get("loc", "0,0").split(",")
                result["lat"], result["lng"] = float(loc[0]), float(loc[1])
                result["asn"]     = d.get("org", "")
                if d.get("hostname") and d["hostname"] not in result["hostnames"]:
                    result["hostnames"].append(d["hostname"])
    except Exception:
        pass
    # AlienVault OTX
    try:
        r = rq.get(f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general", timeout=12)
        if r.status_code == 200:
            d = r.json()
            result["pulses"] = d.get("pulse_info", {}).get("count", 0)
            if not result["country"]:
                result["country"] = d.get("country_name", "")
    except Exception:
        pass
    return result
```

- [ ] **Step 2: Añadir helper `_osint_domain` después de `_osint_ip`**

```python
def _osint_domain(domain: str) -> dict:
    """Query OTX + Cloudflare DoH for a domain."""
    import requests as rq
    result = {"domain": domain, "ips": [], "mx": [], "ns": [], "txt": [],
              "pulses": 0, "malware": 0}
    # Cloudflare DoH — A records
    headers = {"Accept": "application/dns-json"}
    for rtype, key in [("A", "ips"), ("MX", "mx"), ("NS", "ns"), ("TXT", "txt")]:
        try:
            r = rq.get(f"https://cloudflare-dns.com/dns-query?name={domain}&type={rtype}",
                       headers=headers, timeout=8)
            if r.status_code == 200:
                answers = r.json().get("Answer", [])
                result[key] = list({a["data"] for a in answers})
        except Exception:
            pass
    # AlienVault OTX domain
    try:
        r = rq.get(f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/general", timeout=12)
        if r.status_code == 200:
            d = r.json()
            result["pulses"]  = d.get("pulse_info", {}).get("count", 0)
            result["malware"] = len(d.get("malware_families", []))
    except Exception:
        pass
    return result
```

- [ ] **Step 3: Verificar hot-reload**

```
docker compose -f "c:/Users/MattLpzZ/Downloads/REPOSITORIOS/H4CK-OS/docker-compose.yml" logs core --tail=5
```
Expected: `Application startup complete.`

---

## Task 3: Backend — Fase 2: Subdominios + Fase 3: Port Analysis

**Files:**
- Modify: `c:\Users\MattLpzZ\Downloads\REPOSITORIOS\H4CK-OS\core\server.py`

- [ ] **Step 1: Añadir `_enum_subdomains` después de `_osint_domain`**

```python
def _enum_subdomains(domain: str, limit: int = 30) -> list[str]:
    """Enumerate subdomains via crt.sh certificate transparency."""
    import requests as rq
    subs = set()
    # crt.sh
    try:
        r = rq.get(f"https://crt.sh/?q=%.{domain}&output=json", timeout=20)
        if r.status_code == 200:
            for entry in r.json():
                name = entry.get("name_value", "")
                for n in name.split("\n"):
                    n = n.strip().lstrip("*.")
                    if n.endswith(f".{domain}") and "*" not in n:
                        subs.add(n)
    except Exception:
        pass
    # AlienVault OTX passive DNS
    try:
        import requests as rq
        r = rq.get(
            f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
            timeout=12
        )
        if r.status_code == 200:
            for entry in r.json().get("passive_dns", []):
                h = entry.get("hostname", "")
                if h.endswith(f".{domain}") and "*" not in h:
                    subs.add(h)
    except Exception:
        pass
    return sorted(subs)[:limit]
```

- [ ] **Step 2: Añadir `_analyze_ports` después de `_enum_subdomains`**

```python
# Port risk levels and service names
_PORT_META = {
    21: ("FTP", "critical"), 22: ("SSH", "medium"), 23: ("Telnet", "critical"),
    25: ("SMTP", "high"), 53: ("DNS", "medium"), 80: ("HTTP", "medium"),
    110: ("POP3", "high"), 143: ("IMAP", "high"), 443: ("HTTPS", "low"),
    445: ("SMB", "critical"), 1433: ("MSSQL", "critical"), 3306: ("MySQL", "critical"),
    3389: ("RDP", "critical"), 5432: ("PostgreSQL", "high"), 5900: ("VNC", "critical"),
    6379: ("Redis", "critical"), 8080: ("HTTP-Alt", "medium"), 8443: ("HTTPS-Alt", "low"),
    27017: ("MongoDB", "critical"), 9200: ("Elasticsearch", "critical"),
}

def _analyze_ports(ports: list[int], cpes: list[str]) -> list[dict]:
    """Map raw port numbers to enriched service objects."""
    services = []
    for port in ports:
        meta = _PORT_META.get(port, ("Unknown", "medium"))
        service_name, risk = meta
        # Try to extract product/version from CPEs
        banner = ""
        for cpe in cpes:
            if str(port) in cpe or service_name.lower() in cpe.lower():
                banner = cpe.replace("cpe:/a:", "").replace("cpe:/o:", "")
                break
        services.append({
            "port": port, "service": service_name, "risk": risk,
            "banner": banner or f"{service_name} on port {port}",
        })
    return sorted(services, key=lambda x: ["critical","high","medium","low"].index(x["risk"]))
```

- [ ] **Step 3: Verificar hot-reload**

```
docker compose -f "c:/Users/MattLpzZ/Downloads/REPOSITORIOS/H4CK-OS/docker-compose.yml" logs core --tail=5
```
Expected: `Application startup complete.`

---

## Task 4: Backend — Fase 4: Web + Fase 5: CVE Enrichment

**Files:**
- Modify: `c:\Users\MattLpzZ\Downloads\REPOSITORIOS\H4CK-OS\core\server.py`

- [ ] **Step 1: Añadir `_check_web` después de `_analyze_ports`**

```python
def _check_web(target: str, ports: list[int]) -> dict:
    """Fetch HTTP headers and detect tech stack for web-facing targets."""
    import requests as rq
    result = {"urls_checked": [], "findings": [], "techs": [], "headers": {}}
    web_ports = [p for p in ports if p in (80, 443, 8080, 8443, 8000, 8888)]
    if not web_ports:
        return result
    for port in web_ports[:3]:
        scheme = "https" if port in (443, 8443) else "http"
        url = f"{scheme}://{target}:{port}" if port not in (80, 443) else f"{scheme}://{target}"
        try:
            r = rq.get(url, timeout=10, allow_redirects=True, verify=False,
                       headers={"User-Agent": "Mozilla/5.0 (compatible; SecurityScanner/1.0)"})
            result["urls_checked"].append(url)
            hdrs = dict(r.headers)
            result["headers"].update(hdrs)
            # Security headers audit
            missing = []
            for h in ["Strict-Transport-Security", "X-Frame-Options",
                      "Content-Security-Policy", "X-Content-Type-Options",
                      "Referrer-Policy", "Permissions-Policy"]:
                if h.lower() not in {k.lower() for k in hdrs}:
                    missing.append(h)
            if missing:
                result["findings"].append({
                    "type": "missing_headers", "severity": "medium",
                    "detail": f"Cabeceras de seguridad ausentes: {', '.join(missing)}"
                })
            # Tech detection
            server = hdrs.get("Server", hdrs.get("server", ""))
            powered = hdrs.get("X-Powered-By", hdrs.get("x-powered-by", ""))
            for tech in [server, powered]:
                if tech and tech not in result["techs"]:
                    result["techs"].append(tech)
            # Sensitive paths check
            body_lower = r.text.lower()
            for indicator, desc in [
                ("wp-content", "WordPress detectado"),
                ("joomla", "Joomla detectado"),
                ("drupal", "Drupal detectado"),
                ("/wp-login.php", "Panel de login WordPress expuesto"),
                ("phpinfo", "phpinfo() expuesto"),
                (".git", "Directorio .git expuesto"),
            ]:
                if indicator in body_lower or indicator in r.url:
                    result["findings"].append({"type": "cms", "severity": "info", "detail": desc})
        except Exception:
            pass
    return result
```

- [ ] **Step 2: Añadir `_enrich_cves` después de `_check_web`**

```python
def _enrich_cves(vuln_ids: list[str], limit: int = 5) -> list[dict]:
    """Fetch CVSS scores from NVD for up to `limit` CVEs."""
    import requests as rq
    enriched = []
    for cve_id in vuln_ids[:limit]:
        base = {"id": cve_id, "score": 0.0, "severity": "UNKNOWN", "desc": ""}
        try:
            r = rq.get(
                f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}",
                timeout=10
            )
            if r.status_code == 200:
                d = r.json()
                cve = d.get("vulnerabilities", [{}])[0].get("cve", {})
                desc = next((x["value"] for x in cve.get("descriptions", [])
                             if x.get("lang") == "en"), "")
                m = (cve.get("metrics", {}).get("cvssMetricV31") or
                     cve.get("metrics", {}).get("cvssMetricV30") or
                     cve.get("metrics", {}).get("cvssMetricV2") or [{}])
                score = m[0].get("cvssData", {}).get("baseScore", 0) if m else 0
                sev   = m[0].get("cvssData", {}).get("baseSeverity", "UNKNOWN") if m else "UNKNOWN"
                base.update({"score": score, "severity": sev, "desc": desc})
        except Exception:
            pass
        enriched.append(base)
    return sorted(enriched, key=lambda x: x["score"], reverse=True)
```

- [ ] **Step 3: Verificar hot-reload**

```
docker compose -f "c:/Users/MattLpzZ/Downloads/REPOSITORIOS/H4CK-OS/docker-compose.yml" logs core --tail=5
```

---

## Task 5: Backend — Fase 6: Report + Endpoint /api/mission/start

**Files:**
- Modify: `c:\Users\MattLpzZ\Downloads\REPOSITORIOS\H4CK-OS\core\server.py`

- [ ] **Step 1: Añadir `_build_mission_report` después de `_enrich_cves`**

```python
def _build_mission_report(data: dict) -> str:
    """Build a structured markdown pentest report from mission data."""
    target     = data.get("target", "")
    instruction= data.get("instruction", "")
    osint      = data.get("osint", {})
    subdomains = data.get("subdomains", [])
    services   = data.get("services", [])
    web        = data.get("web", {})
    cves       = data.get("cves", [])
    score      = data.get("risk_score", 50)

    crit = [c for c in cves if c["score"] >= 9]
    high = [c for c in cves if 7 <= c["score"] < 9]
    med  = [c for c in cves if 4 <= c["score"] < 7]
    crit_svc = [s for s in services if s["risk"] == "critical"]

    date_str = datetime.now().strftime("%Y-%m-%d %H:%M")

    lines = [
        f"# Informe de Auditoría de Seguridad — {target}",
        f"**Fecha:** {date_str}  |  **Score de Riesgo:** {score}/100",
        "",
        "---",
        "",
        "## Resumen Ejecutivo",
        "",
    ]

    if crit or crit_svc:
        lines.append(f"El objetivo **{target}** presenta **riesgo CRÍTICO**. "
                     f"Se identificaron {len(crit)} vulnerabilidades críticas y "
                     f"{len(crit_svc)} servicios de alto riesgo expuestos.")
    elif high:
        lines.append(f"El objetivo **{target}** presenta **riesgo ALTO**. "
                     f"Se identificaron {len(high)} vulnerabilidades de severidad alta.")
    else:
        lines.append(f"El objetivo **{target}** presenta un perfil de riesgo moderado.")

    if instruction:
        lines += ["", f"**Enfoque de la auditoría:** {instruction}"]

    lines += ["", "---", "", "## 1. Información del Objetivo", ""]
    lines.append(f"| Campo | Valor |")
    lines.append(f"|-------|-------|")
    lines.append(f"| IP | {osint.get('ip', 'N/A')} |")
    lines.append(f"| Organización | {osint.get('org', 'N/A')} |")
    lines.append(f"| País | {osint.get('country', 'N/A')} / {osint.get('city', 'N/A')} |")
    lines.append(f"| ASN | {osint.get('asn', 'N/A')} |")
    lines.append(f"| Pulsos OTX | {osint.get('pulses', 0)} (inteligencia de amenazas) |")
    if osint.get("hostnames"):
        lines.append(f"| Hostnames | {', '.join(osint['hostnames'][:5])} |")
    if osint.get("tags"):
        lines.append(f"| Tags Shodan | {', '.join(osint['tags'])} |")

    if subdomains:
        lines += ["", "---", "", "## 2. Subdominios Descubiertos", ""]
        lines.append(f"Se encontraron **{len(subdomains)} subdominios**:")
        lines.append("")
        for sub in subdomains[:20]:
            lines.append(f"- `{sub}`")
        if len(subdomains) > 20:
            lines.append(f"- *(+{len(subdomains)-20} más)*")

    if services:
        lines += ["", "---", "", "## 3. Servicios y Puertos Expuestos", ""]
        lines.append("| Puerto | Servicio | Riesgo | Banner |")
        lines.append("|--------|----------|--------|--------|")
        for s in services:
            risk_badge = {"critical": "🔴 CRÍTICO", "high": "🟠 ALTO",
                          "medium": "🟡 MEDIO", "low": "🟢 BAJO"}.get(s["risk"], s["risk"])
            lines.append(f"| {s['port']} | {s['service']} | {risk_badge} | {s['banner'][:60]} |")

    if web.get("findings") or web.get("techs"):
        lines += ["", "---", "", "## 4. Análisis Web", ""]
        if web.get("techs"):
            lines.append(f"**Tecnologías detectadas:** {', '.join(web['techs'])}")
        if web.get("findings"):
            lines.append("")
            lines.append("**Hallazgos:**")
            for f in web["findings"]:
                sev = {"critical": "🔴", "high": "🟠", "medium": "🟡", "info": "🔵"}.get(f["severity"], "⚪")
                lines.append(f"- {sev} {f['detail']}")

    if cves:
        lines += ["", "---", "", "## 5. Vulnerabilidades (CVE)", ""]
        lines.append("| CVE | CVSS | Severidad | Descripción |")
        lines.append("|-----|------|-----------|-------------|")
        for c in cves:
            sev_badge = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"}.get(
                c["severity"].upper(), "⚪")
            desc = (c["desc"][:80] + "...") if len(c.get("desc", "")) > 80 else c.get("desc", "")
            lines.append(f"| `{c['id']}` | **{c['score']}** | {sev_badge} {c['severity']} | {desc} |")

    lines += ["", "---", "", "## 6. Recomendaciones", ""]
    recs = []
    if crit_svc:
        ports_str = ", ".join(str(s["port"]) for s in crit_svc)
        recs.append(f"1. **Cerrar/restringir acceso** a los puertos críticos: {ports_str} — limitar por IP o VPN.")
    if crit:
        recs.append(f"2. **Parchear inmediatamente** las {len(crit)} vulnerabilidades críticas identificadas.")
    if web.get("findings"):
        recs.append("3. **Implementar cabeceras de seguridad HTTP** (HSTS, CSP, X-Frame-Options).")
    if osint.get("pulses", 0) > 5:
        recs.append(f"4. **Investigar actividad maliciosa** — {osint['pulses']} pulsos en AlienVault OTX.")
    if subdomains:
        recs.append(f"5. **Auditar subdominios** — {len(subdomains)} descubiertos, verificar exposición de cada uno.")
    if not recs:
        recs.append("1. Mantener sistemas actualizados y monitorizar continuamente la superficie de ataque.")
    lines += recs

    lines += ["", "---", "", f"*Generado por H4CK-OS Mission Orchestrator · {date_str}*"]
    return "\n".join(lines)
```

- [ ] **Step 2: Añadir el endpoint `POST /api/mission/start`**

Añadir después de `@app.post("/api/vault/reindex")`:

```python
@app.post("/api/mission/start")
async def mission_start(body: MissionRequest):
    async def generate():
        loop    = asyncio.get_event_loop()
        target  = body.target.strip()
        instr   = body.instruction.strip()
        mission = {"target": target, "instruction": instr,
                   "osint": {}, "subdomains": [], "services": [],
                   "web": {}, "cves": [], "risk_score": 50}

        def evt(phase, status, msg, data=None):
            payload = {"phase": phase, "status": status, "msg": msg}
            if data is not None:
                payload["data"] = data
            return sse({"type": "mission_event", **payload})

        # ── Resolve target ───────────────────────────────────────────────
        yield sse({"type": "mission_start", "target": target})
        resolved = await loop.run_in_executor(_executor, lambda: _resolve_target(target))
        domain   = resolved["domain"]
        ip       = resolved["ip"]

        # ── Phase 1: OSINT ───────────────────────────────────────────────
        yield evt("osint", "running", f"Consultando OSINT para {target}...")

        if domain and not ip:
            dom_data = await loop.run_in_executor(_executor, lambda: _osint_domain(domain))
            ips = dom_data.get("ips", [])
            yield evt("dns", "done", f"DNS resuelto: {len(ips)} IPs encontradas", {"records": dom_data})
            ip = ips[0].split("/")[0] if ips else None

        if ip:
            osint_data = await loop.run_in_executor(_executor, lambda: _osint_ip(ip))
            mission["osint"] = osint_data
            yield evt("osint", "done",
                      f"OSINT completo — {len(osint_data['ports'])} puertos, "
                      f"{len(osint_data['vulns'])} CVEs, Org: {osint_data.get('org','?')}",
                      {"osint": osint_data})
        else:
            yield evt("osint", "warn", "No se pudo resolver la IP del objetivo")

        # ── Phase 2: Subdomains (only for domains) ───────────────────────
        if domain:
            yield evt("subdomains", "running", f"Enumerando subdominios de {domain}...")
            subs = await loop.run_in_executor(_executor, lambda: _enum_subdomains(domain))
            mission["subdomains"] = subs
            yield evt("subdomains", "done",
                      f"{len(subs)} subdominios descubiertos" if subs else "No se encontraron subdominios",
                      {"subdomains": subs})

        # ── Phase 3: Port Analysis ────────────────────────────────────────
        raw_ports = mission["osint"].get("ports", [])
        if raw_ports:
            yield evt("ports", "running", f"Analizando {len(raw_ports)} puertos...")
            services = await loop.run_in_executor(
                _executor, lambda: _analyze_ports(raw_ports, mission["osint"].get("cpes", []))
            )
            mission["services"] = services
            crit_count = sum(1 for s in services if s["risk"] == "critical")
            yield evt("ports", "done",
                      f"{len(services)} servicios analizados — {crit_count} críticos",
                      {"services": services})
        else:
            yield evt("ports", "warn", "No hay datos de puertos — Shodan no tiene este IP indexado")

        # ── Phase 4: Web (adaptive — only if web ports found) ────────────
        web_target = domain or ip
        web_ports  = [s["port"] for s in mission["services"] if s["port"] in (80, 443, 8080, 8443, 8000)]
        if web_ports and web_target:
            yield evt("web", "running",
                      f"Analizando superficie web en {web_target} (puertos: {web_ports})...")
            web_data = await loop.run_in_executor(
                _executor, lambda: _check_web(web_target, web_ports)
            )
            mission["web"] = web_data
            findings_count = len(web_data.get("findings", []))
            yield evt("web", "done",
                      f"Web analizado — {findings_count} hallazgos, techs: {', '.join(web_data.get('techs', [])) or 'N/A'}",
                      {"web": web_data})
        elif not web_ports:
            yield evt("web", "skip", "Sin puertos web detectados — fase web omitida")

        # ── Phase 5: CVE Enrichment (adaptive — only if vulns found) ─────
        vuln_ids = mission["osint"].get("vulns", [])
        if vuln_ids:
            yield evt("cves", "running",
                      f"Enriqueciendo {min(len(vuln_ids),5)}/{len(vuln_ids)} CVEs con NVD...")
            cves = await loop.run_in_executor(_executor, lambda: _enrich_cves(vuln_ids))
            mission["cves"] = cves
            crit_cves = sum(1 for c in cves if c["score"] >= 9)
            yield evt("cves", "done",
                      f"{len(cves)} CVEs enriquecidos — {crit_cves} críticos",
                      {"cves": cves})
        else:
            yield evt("cves", "skip", "No se detectaron CVEs en Shodan — fase de vulnerabilidades omitida")

        # ── Risk Score ────────────────────────────────────────────────────
        score = 100
        score -= sum(1 for c in mission["cves"] if c["score"] >= 9) * 18
        score -= sum(1 for c in mission["cves"] if 7 <= c["score"] < 9) * 10
        score -= sum(1 for c in mission["cves"] if 4 <= c["score"] < 7) * 4
        score -= sum(1 for s in mission["services"] if s["risk"] == "critical") * 10
        score -= sum(1 for s in mission["services"] if s["risk"] == "high") * 5
        score -= len(web_data.get("findings", [])) * 3 if mission.get("web") else 0
        score -= min(len(mission["subdomains"]) * 1, 10)
        if mission["osint"].get("pulses", 0) > 10: score -= 15
        mission["risk_score"] = max(0, min(100, round(score)))

        # ── Phase 6: Report ───────────────────────────────────────────────
        yield evt("report", "running", "Generando informe profesional...")
        report_md = await loop.run_in_executor(
            _executor, lambda: _build_mission_report(mission)
        )
        # Save to vault
        report_title = f"Pentest {target} — {datetime.now().strftime('%Y-%m-%d')}"
        saved_path   = await loop.run_in_executor(
            _executor, lambda: vault_save(report_md, "Reportes", report_title)
        )
        yield evt("report", "done", f"Informe guardado en vault: {saved_path}",
                  {"report": report_md, "path": saved_path, "score": mission["risk_score"]})
        yield sse({"type": "mission_complete", "score": mission["risk_score"], "target": target})

    return StreamingResponse(
        (chunk async for chunk in generate()),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )
```

- [ ] **Step 3: Verificar que el endpoint existe**

```
docker exec h4ck-os-core curl -s http://localhost:7860/openapi.json | python -c "import json,sys; routes=[r for r in json.load(sys.stdin)['paths']]; print([r for r in routes if 'mission' in r])"
```
Expected: `['/api/mission/start']`

---

## Task 6: Frontend — MissionPanel.jsx

**Files:**
- Create: `c:\Users\MattLpzZ\Downloads\REPOSITORIOS\H4CK-OS\netscope\src\pages\MissionPanel.jsx`

- [ ] **Step 1: Crear el archivo MissionPanel.jsx completo**

```jsx
import { useState, useRef, useEffect } from "react";

const AI = "http://localhost:7860";

const PHASE_LABELS = {
  osint:      { label: "OSINT",        icon: "🔍", color: "#0a84ff" },
  dns:        { label: "DNS",          icon: "🌐", color: "#0a84ff" },
  subdomains: { label: "Subdominios",  icon: "🕸", color: "#bf5af2" },
  ports:      { label: "Puertos",      icon: "⬡",  color: "#32d74b" },
  web:        { label: "Web",          icon: "🌍", color: "#ffd60a" },
  cves:       { label: "CVEs",         icon: "⚠",  color: "#ff6b35" },
  report:     { label: "Reporte",      icon: "📄", color: "#32d74b" },
};

function PhaseRow({ phase, status, msg }) {
  const meta   = PHASE_LABELS[phase] || { label: phase, icon: "▸", color: "#4a5568" };
  const colors = { running: meta.color, done: "#32d74b", warn: "#ffd60a", skip: "#2a3345", error: "#ff2d55" };
  const icons  = { running: "◌", done: "✓", warn: "⚠", skip: "—", error: "✕" };
  const color  = colors[status] || "#4a5568";
  return (
    <div style={{ display: "flex", alignItems: "flex-start", gap: 10, padding: "6px 0",
                  borderBottom: "1px solid #0a0e18", opacity: status === "skip" ? 0.4 : 1 }}>
      <div style={{ width: 18, height: 18, borderRadius: "50%", background: `${color}18`,
                    border: `1px solid ${color}44`, display: "flex", alignItems: "center",
                    justifyContent: "center", flexShrink: 0, marginTop: 1 }}>
        <span style={{ fontSize: 8, color, animation: status === "running" ? "spin 1s linear infinite" : "none" }}>
          {icons[status] || "▸"}
        </span>
      </div>
      <div style={{ flex: 1, minWidth: 0 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 6, marginBottom: 2 }}>
          <span style={{ fontSize: 7, color: meta.color, fontWeight: 700, letterSpacing: 1.5 }}>
            {meta.icon} {meta.label.toUpperCase()}
          </span>
          <span style={{ fontSize: 6, color: color, background: `${color}10`,
                         padding: "1px 5px", borderRadius: 3, letterSpacing: 1 }}>
            {status.toUpperCase()}
          </span>
        </div>
        <div style={{ fontSize: 9, color: "#6a7585", lineHeight: 1.5 }}>{msg}</div>
      </div>
    </div>
  );
}

function RiskGauge({ score }) {
  const color = score < 30 ? "#ff2d55" : score < 60 ? "#ffd60a" : "#32d74b";
  const label = score < 30 ? "CRÍTICO" : score < 60 ? "ALTO" : score < 80 ? "MEDIO" : "BAJO";
  return (
    <div style={{ display: "flex", flexDirection: "column", alignItems: "center", gap: 4 }}>
      <div style={{ fontSize: 36, fontFamily: "'Orbitron',monospace", fontWeight: 900, color,
                    textShadow: `0 0 20px ${color}60` }}>
        {score}
      </div>
      <div style={{ fontSize: 7, color, letterSpacing: 3, fontWeight: 700 }}>{label}</div>
      <div style={{ fontSize: 7, color: "#4a5568", letterSpacing: 1 }}>RISK SCORE / 100</div>
    </div>
  );
}

export default function MissionPanel({ onBack }) {
  const [target,      setTarget]      = useState("");
  const [instruction, setInstruction] = useState("");
  const [running,     setRunning]     = useState(false);
  const [phases,      setPhases]      = useState([]);
  const [report,      setReport]      = useState(null);
  const [score,       setScore]       = useState(null);
  const [savedPath,   setSavedPath]   = useState("");
  const [exportFmt,   setExportFmt]   = useState(null);
  const abortRef  = useRef(null);
  const scrollRef = useRef(null);

  useEffect(() => {
    if (scrollRef.current) scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
  }, [phases]);

  function upsertPhase(phase, status, msg) {
    setPhases(prev => {
      const idx = prev.findLastIndex(p => p.phase === phase);
      if (idx >= 0 && prev[idx].status === "running") {
        const updated = [...prev];
        updated[idx] = { phase, status, msg };
        return updated;
      }
      return [...prev, { phase, status, msg }];
    });
  }

  async function startMission() {
    if (!target.trim() || running) return;
    abortRef.current?.abort();
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setRunning(true);
    setPhases([]);
    setReport(null);
    setScore(null);
    setSavedPath("");

    try {
      const resp = await fetch(`${AI}/api/mission/start`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: target.trim(), instruction: instruction.trim() }),
        signal: ctrl.signal,
      });
      const reader  = resp.body.getReader();
      const decoder = new TextDecoder();
      let buf = "";

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        const lines = buf.split("\n");
        buf = lines.pop();
        for (const line of lines) {
          if (!line.startsWith("data: ")) continue;
          let data; try { data = JSON.parse(line.slice(6)); } catch { continue; }

          if (data.type === "mission_event") {
            upsertPhase(data.phase, data.status, data.msg);
            if (data.data?.report) {
              setReport(data.data.report);
              setSavedPath(data.data.path || "");
            }
          } else if (data.type === "mission_complete") {
            setScore(data.score);
          }
        }
      }
    } catch (e) {
      if (e.name !== "AbortError") {
        setPhases(prev => [...prev, { phase: "error", status: "error", msg: "Error de conexión con el servidor" }]);
      }
    } finally {
      setRunning(false);
      abortRef.current = null;
    }
  }

  async function exportReport(fmt) {
    if (!report) return;
    setExportFmt(fmt);
    try {
      const resp = await fetch(`${AI}/api/report/export`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ content: report, format: fmt, title: `Pentest ${target}` }),
      });
      if (!resp.ok) return;
      const blob = await resp.blob();
      const url  = URL.createObjectURL(blob);
      const a    = document.createElement("a");
      a.href     = url;
      a.download = `pentest-${target.replace(/[^a-z0-9]/gi, "-")}-${Date.now()}.${fmt}`;
      a.click();
      URL.revokeObjectURL(url);
    } catch {}
    finally { setExportFmt(null); }
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", height: "100vh",
                  background: "#060810", color: "#e5e5e7",
                  fontFamily: "'IBM Plex Mono','JetBrains Mono',monospace" }}>
      <style>{`
        @keyframes spin { to { transform: rotate(360deg) } }
        @keyframes fadeIn { from { opacity:0; transform:translateY(4px) } to { opacity:1; transform:none } }
        ::-webkit-scrollbar { width: 3px } ::-webkit-scrollbar-thumb { background: #12182a }
      `}</style>

      {/* HEADER */}
      <div style={{ height: 44, display: "flex", alignItems: "center", gap: 10,
                    padding: "0 16px", borderBottom: "1px solid #0e1424", flexShrink: 0 }}>
        <span style={{ fontFamily: "'Orbitron'", fontSize: 11, fontWeight: 900,
                        color: "#ff2d55", letterSpacing: 3 }}>MISSION</span>
        <span style={{ fontSize: 7, color: "#ff2d5560", letterSpacing: 2 }}>ORCHESTRATOR</span>
        <div style={{ flex: 1 }} />
        {running && (
          <button onClick={() => abortRef.current?.abort()}
                  style={{ background: "#ff2d5510", border: "1px solid #ff2d5540",
                           borderRadius: 5, color: "#ff2d55", fontSize: 9,
                           padding: "4px 12px", cursor: "pointer", letterSpacing: 1 }}>
            ⏹ ABORT
          </button>
        )}
      </div>

      <div style={{ flex: 1, display: "flex", overflow: "hidden" }}>

        {/* LEFT — Target + Phases */}
        <div style={{ width: 340, borderRight: "1px solid #0e1424", display: "flex",
                      flexDirection: "column", flexShrink: 0 }}>

          {/* Target input */}
          <div style={{ padding: 14, borderBottom: "1px solid #0e1424" }}>
            <div style={{ fontSize: 7, color: "#4a5568", letterSpacing: 2, marginBottom: 6 }}>OBJETIVO</div>
            <input
              value={target}
              onChange={e => setTarget(e.target.value)}
              onKeyDown={e => e.key === "Enter" && !e.shiftKey && startMission()}
              placeholder="192.168.1.1 o empresa.com"
              style={{ width: "100%", background: "#0a0e18", border: "1px solid #12182a",
                       borderRadius: 6, padding: "8px 10px", color: "#e5e5e7", fontSize: 10,
                       fontFamily: "inherit", outline: "none", boxSizing: "border-box" }}
            />
            <div style={{ fontSize: 7, color: "#4a5568", letterSpacing: 2, margin: "10px 0 6px" }}>
              INSTRUCCIÓN (opcional)
            </div>
            <textarea
              value={instruction}
              onChange={e => setInstruction(e.target.value)}
              placeholder='ej: "enfócate en el panel admin" · "busca SQLi" · "revisa el login"'
              rows={2}
              style={{ width: "100%", background: "#0a0e18", border: "1px solid #12182a",
                       borderRadius: 6, padding: "8px 10px", color: "#8a9bb0", fontSize: 9,
                       fontFamily: "inherit", outline: "none", resize: "none", boxSizing: "border-box",
                       lineHeight: 1.5 }}
            />
            <button
              onClick={running ? () => abortRef.current?.abort() : startMission}
              disabled={!target.trim() && !running}
              style={{
                marginTop: 10, width: "100%", padding: "10px",
                background: running ? "#ff2d5518" : target.trim() ? "linear-gradient(135deg,#ff2d55,#c41230)" : "#0a0e18",
                border: `1px solid ${running ? "#ff2d5544" : target.trim() ? "#ff2d55" : "#12182a"}`,
                borderRadius: 7, color: running ? "#ff2d55" : target.trim() ? "#fff" : "#4a5568",
                fontSize: 10, fontWeight: 700, letterSpacing: 2, cursor: (!target.trim() && !running) ? "default" : "pointer",
                fontFamily: "'Orbitron',monospace",
              }}>
              {running ? "⏹ ABORTAR MISIÓN" : "▶ INICIAR MISIÓN"}
            </button>
          </div>

          {/* Phases log */}
          <div ref={scrollRef} style={{ flex: 1, overflowY: "auto", padding: "10px 14px" }}>
            {phases.length === 0 && !running && (
              <div style={{ display: "flex", flexDirection: "column", alignItems: "center",
                            justifyContent: "center", height: "100%", gap: 8, opacity: 0.3 }}>
                <div style={{ fontSize: 28, color: "#ff2d55" }}>◎</div>
                <div style={{ fontSize: 8, color: "#4a5568", letterSpacing: 2, textAlign: "center" }}>
                  INTRODUCE UN OBJETIVO<br />Y PULSA INICIAR MISIÓN
                </div>
              </div>
            )}
            {phases.map((p, i) => (
              <PhaseRow key={i} phase={p.phase} status={p.status} msg={p.msg} />
            ))}
          </div>

          {/* Risk score */}
          {score !== null && (
            <div style={{ padding: 16, borderTop: "1px solid #0e1424", textAlign: "center",
                          animation: "fadeIn .4s ease" }}>
              <RiskGauge score={score} />
            </div>
          )}
        </div>

        {/* RIGHT — Report */}
        <div style={{ flex: 1, display: "flex", flexDirection: "column", overflow: "hidden" }}>
          {report ? (
            <>
              {/* Report toolbar */}
              <div style={{ padding: "8px 14px", borderBottom: "1px solid #0e1424",
                            display: "flex", alignItems: "center", gap: 8, flexShrink: 0 }}>
                <span style={{ fontSize: 7, color: "#32d74b", letterSpacing: 2, flex: 1 }}>
                  ✓ INFORME GENERADO — {savedPath.split("/").pop() || ""}
                </span>
                {[["TXT", "txt"], ["PDF", "pdf"], ["Word", "docx"]].map(([label, fmt]) => (
                  <button key={fmt} onClick={() => exportReport(fmt)}
                          disabled={exportFmt !== null}
                          style={{ background: "#0a0e18", border: "1px solid #12182a",
                                   borderRadius: 5, color: "#4a5568", fontSize: 8,
                                   padding: "4px 10px", cursor: "pointer", letterSpacing: 0.5 }}>
                    {exportFmt === fmt ? "..." : `⬇ ${label}`}
                  </button>
                ))}
              </div>
              {/* Report content */}
              <div style={{ flex: 1, overflowY: "auto", padding: "16px 20px" }}>
                <pre style={{ fontSize: 9, color: "#8a9bb0", lineHeight: 1.8,
                              whiteSpace: "pre-wrap", wordBreak: "break-word",
                              fontFamily: "inherit", margin: 0 }}>
                  {report}
                </pre>
              </div>
            </>
          ) : (
            <div style={{ flex: 1, display: "flex", alignItems: "center", justifyContent: "center",
                          flexDirection: "column", gap: 10, opacity: 0.2 }}>
              <div style={{ fontSize: 48, color: "#ff2d55" }}>◎</div>
              <div style={{ fontSize: 8, color: "#4a5568", letterSpacing: 3 }}>
                INFORME APARECERÁ AQUÍ
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
```

- [ ] **Step 2: Verificar que el archivo existe**

```
dir "c:\Users\MattLpzZ\Downloads\REPOSITORIOS\H4CK-OS\netscope\src\pages\MissionPanel.jsx"
```
Expected: archivo listado sin error.

---

## Task 7: Navigation — Añadir MISSION a OSShell y App.jsx

**Files:**
- Modify: `c:\Users\MattLpzZ\Downloads\REPOSITORIOS\H4CK-OS\netscope\src\OSShell.jsx`
- Modify: `c:\Users\MattLpzZ\Downloads\REPOSITORIOS\H4CK-OS\netscope\src\App.jsx`

- [ ] **Step 1: Añadir MISSION al array PAGES en OSShell.jsx**

Buscar el array `const PAGES = [` y añadir MISSION como PRIMER elemento (para que aparezca arriba):

```jsx
const PAGES = [
  { id: "mission",    icon: "◎", label: "Mission",      color: "#ff2d55", sub: "Auto Pentest" },
  { id: "netscope",    icon: "⬡", label: "NetScope",     color: "#32d74b", sub: "Network Intel" },
  { id: "recon",       icon: "🕷", label: "Web Recon",    color: "#0a84ff", sub: "OSINT" },
  { id: "obbuilder",   icon: "⚙", label: "OB Builder",   color: "#bf5af2", sub: "Config Tool" },
  { id: "breachscope", icon: "💧", label: "BreachScope",  color: "#ff2d55", sub: "Leak Intel" },
  { id: "bincheck",    icon: "💳", label: "BIN Checker",  color: "#bf5af2", sub: "Card Intel" },
];
```

- [ ] **Step 2: Añadir `mission` en App.jsx**

En `App.jsx`, añadir el import de MissionPanel y la ruta:

```jsx
import { useState } from "react";
import OSShell from "./OSShell.jsx";
import NetScopeApp from "./NetScopeApp.jsx";
import WebReconPage from "./pages/WebReconPage.jsx";
import OBBuilder from "./pages/OBBuilder.jsx";
import BreachScope from "./pages/BreachScope.jsx";
import BINChecker from "./pages/BINChecker.jsx";
import MissionPanel from "./pages/MissionPanel.jsx";

export default function App() {
  const [page, setPage] = useState("mission");
  const nav = p => setPage(p);

  return (
    <OSShell page={page} onNavigate={nav}>
      {page === "mission"     && <MissionPanel   onBack={() => nav("netscope")} />}
      {page === "netscope"    && <NetScopeApp    onBack={() => nav("netscope")} />}
      {page === "recon"       && <WebReconPage   onBack={() => nav("netscope")} />}
      {page === "obbuilder"   && <OBBuilder      onBack={() => nav("netscope")} />}
      {page === "breachscope" && <BreachScope    onBack={() => nav("netscope")} />}
      {page === "bincheck"    && <BINChecker     onBack={() => nav("netscope")} />}
    </OSShell>
  );
}
```

Nota: `useState("mission")` hace que Mission sea la página por defecto al abrir H4CK-OS.

- [ ] **Step 3: Verificar que Vite hot-reloads sin errores**

Abrir `http://localhost:4200` — debe aparecer MISSION en la sidebar y como pantalla por defecto.

---

## Self-Review

### Spec coverage
- ✓ Target input (IP o dominio) → Task 6
- ✓ Instrucción opcional → Task 6 + endpoint
- ✓ START MISSION → Task 6
- ✓ Fase OSINT (Shodan + ipinfo + OTX) → Task 2
- ✓ Fase DNS/Subdomains (Cloudflare DoH + crt.sh + OTX passive DNS) → Task 3
- ✓ Fase Port Analysis → Task 3
- ✓ Fase Web (adaptive — solo si hay web ports) → Task 4
- ✓ Fase CVE enrichment (adaptive — solo si hay vulns) → Task 4
- ✓ Risk score → Task 5 (endpoint)
- ✓ Reporte profesional markdown → Task 5
- ✓ Guardado en vault → Task 5 (usa vault_save ya existente)
- ✓ Export PDF/Word/TXT → Task 6 (usa /api/report/export ya existente)
- ✓ ABORT button → Task 6
- ✓ Panel MISSION en navegación → Task 7
- ✓ Mission como página por defecto → Task 7

### Placeholder scan
- Sin TBDs. Todos los pasos tienen código completo.

### Type consistency
- `MissionRequest` definido en Task 1, usado en endpoint Task 5.
- `_resolve_target` → `{ip, domain, is_ip, display}` definido Task 1, usado Task 5.
- `_osint_ip` → `{ip, ports, vulns, cpes, hostnames, tags, org, country, city, lat, lng, asn, pulses}` definido Task 2, usado Task 5 como `mission["osint"]`.
- `_analyze_ports(raw_ports, cpes)` → `list[{port, service, risk, banner}]` definido Task 3, usado Task 5 como `mission["services"]`.
- `_check_web(target, ports)` → `{urls_checked, findings, techs, headers}` definido Task 4, usado Task 5 como `mission["web"]`.
- `_enrich_cves(vuln_ids)` → `list[{id, score, severity, desc}]` definido Task 4, usado Task 5 como `mission["cves"]`.
- `_build_mission_report(data)` recibe dict con keys: `target, instruction, osint, subdomains, services, web, cves, risk_score` — todos asignados en Task 5 endpoint.
- `upsertPhase(phase, status, msg)` definida y usada dentro de MissionPanel Task 6.
- `exportReport(fmt)` llama `/api/report/export` (ya existe de tarea anterior).
- SSE event type `"mission_event"` emitido en Task 5, manejado en Task 6.
- SSE event type `"mission_complete"` emitido en Task 5, manejado en Task 6.
