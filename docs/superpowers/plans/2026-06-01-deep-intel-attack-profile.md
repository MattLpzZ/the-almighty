# H4CK-OS Deep Intel + Attack Profile Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Añadir dos fases nuevas al Mission Orchestrator — INTEL (recon profundo con 6 APIs gratuitas + arsenal de dorks) y ATTACK (perfil de atacante con kill chain, credenciales por defecto, módulos MSF y vectores de phishing).

**Architecture:** Dos nuevas funciones helper en server.py (`_deep_intel`, `_attacker_profile`) + dos constants (`_DEFAULT_CREDS`, `_CVE_TO_MSF`) + actualización del report builder y del endpoint SSE para emitir 2 fases nuevas + actualización de MissionPanel.jsx para mostrar INTEL, ATTACK y el Dork Arsenal como UI interactiva.

**Tech Stack:** FastAPI + asyncio + requests (backend), React 18 inline styles (frontend), APIs: HIBP, LeakIX, GitHub Search, URLScan.io, Wayback CDX, HackerTarget.

---

## File Map

| Archivo | Op | Responsabilidad |
|---------|----|-----------------|
| `core/server.py` | Modify | `_deep_intel()`, `_DEFAULT_CREDS`, `_CVE_TO_MSF`, `_attacker_profile()`, actualizar `_build_mission_report()`, actualizar `/api/mission/start` |
| `netscope/src/pages/MissionPanel.jsx` | Modify | Añadir INTEL+ATTACK a PHASE_LABELS, añadir Dork Arsenal y Attack Profile UI en panel derecho |

---

## Task 1: Backend — `_deep_intel()` helper

**Files:**
- Modify: `c:\Users\MattLpzZ\Downloads\REPOSITORIOS\H4CK-OS\core\server.py`

- [ ] **Step 1: Insertar `_deep_intel` justo después de `_enrich_cves` (antes de `_build_mission_report`)**

Buscar la línea `def _build_mission_report(data: dict) -> str:` e insertar ANTES:

```python
def _deep_intel(domain: str, ip: str) -> dict:
    """Deep recon: HIBP + LeakIX + GitHub + URLScan + Wayback + ReverseIP + Dorks."""
    import requests as rq
    result = {
        "breaches":    [],
        "leaks":       [],
        "github_hits": [],
        "urlscans":    [],
        "wayback":     [],
        "reverse_ip":  [],
        "dorks":       {},
    }
    target = domain or ip

    # ── 1. HaveIBeenPwned — breaches por dominio ────────────────────────────
    if domain:
        try:
            r = rq.get(
                f"https://haveibeenpwned.com/api/v3/breaches?domain={domain}",
                headers={"User-Agent": "H4CK-OS-SecurityScanner/1.0"},
                timeout=12
            )
            if r.status_code == 200:
                for b in r.json()[:8]:
                    result["breaches"].append({
                        "name":       b.get("Name", ""),
                        "date":       b.get("BreachDate", ""),
                        "count":      b.get("PwnCount", 0),
                        "data_types": b.get("DataClasses", [])[:5],
                    })
        except Exception:
            pass

    # ── 2. LeakIX — servicios/datos expuestos ──────────────────────────────
    try:
        q = domain or ip
        r = rq.get(
            f"https://leakix.net/api/search?q={q}&scope=leak",
            headers={"Accept": "application/json",
                     "User-Agent": "H4CK-OS-SecurityScanner/1.0"},
            timeout=12
        )
        if r.status_code == 200:
            items = r.json() if isinstance(r.json(), list) else []
            for item in items[:5]:
                result["leaks"].append({
                    "plugin":   item.get("plugin", ""),
                    "host":     item.get("ip", ""),
                    "summary":  item.get("summary", "")[:200],
                    "severity": item.get("severity", ""),
                })
    except Exception:
        pass

    # ── 3. GitHub Search — dominio en código público ────────────────────────
    if domain:
        try:
            r = rq.get(
                f"https://api.github.com/search/code?q={domain}+in:file&per_page=10",
                headers={"Accept": "application/vnd.github.v3+json",
                         "User-Agent": "H4CK-OS-SecurityScanner/1.0"},
                timeout=15
            )
            if r.status_code == 200:
                for item in r.json().get("items", [])[:10]:
                    result["github_hits"].append({
                        "repo": item.get("repository", {}).get("full_name", ""),
                        "file": item.get("name", ""),
                        "url":  item.get("html_url", ""),
                        "path": item.get("path", ""),
                    })
        except Exception:
            pass

    # ── 4. URLScan.io — historial de scans ─────────────────────────────────
    try:
        q = f"domain:{domain}" if domain else f"ip:{ip}"
        r = rq.get(
            f"https://urlscan.io/api/v1/search/?q={q}&size=5",
            headers={"User-Agent": "H4CK-OS-SecurityScanner/1.0"},
            timeout=12
        )
        if r.status_code == 200:
            for scan in r.json().get("results", [])[:5]:
                result["urlscans"].append({
                    "url":       scan.get("page", {}).get("url", ""),
                    "date":      scan.get("task", {}).get("time", "")[:10],
                    "server":    scan.get("page", {}).get("server", ""),
                    "malicious": scan.get("verdicts", {}).get("overall", {}).get("malicious", False),
                })
    except Exception:
        pass

    # ── 5. Wayback CDX — URLs históricas ────────────────────────────────────
    if domain:
        try:
            r = rq.get(
                f"https://web.archive.org/cdx/search/cdx"
                f"?url=*.{domain}/*&output=json&limit=20&fl=original,timestamp"
                f"&filter=statuscode:200&collapse=urlkey",
                timeout=20
            )
            if r.status_code == 200:
                rows = r.json()
                for row in rows[1:21]:
                    if len(row) >= 2:
                        result["wayback"].append({"url": row[0], "date": row[1][:8]})
        except Exception:
            pass

    # ── 6. Reverse IP — HackerTarget ────────────────────────────────────────
    if ip:
        try:
            r = rq.get(
                f"https://api.hackertarget.com/reverseiplookup/?q={ip}",
                timeout=10
            )
            if r.status_code == 200 and "error" not in r.text.lower():
                result["reverse_ip"] = [
                    line.strip() for line in r.text.splitlines() if line.strip()
                ][:20]
        except Exception:
            pass

    # ── 7. Dork Arsenal ──────────────────────────────────────────────────────
    t = domain or ip
    result["dorks"] = {
        "Credenciales / Leaks": [
            f'site:pastebin.com "{t}"',
            f'site:github.com "{t}" password OR secret OR token OR apikey',
            f'site:trello.com "{t}"',
            f'"{t}" "password" filetype:xls OR filetype:csv OR filetype:txt',
            f'"{t}" filetype:sql OR filetype:db OR filetype:bak',
            f'"{t}" "DB_PASSWORD" OR "DB_USER" OR "API_KEY" OR "SECRET_KEY"',
        ],
        "Archivos expuestos": [
            f'site:{t} filetype:env OR filetype:log OR filetype:conf',
            f'site:{t} filetype:xls OR filetype:xlsx OR filetype:csv',
            f'site:{t} filetype:sql OR filetype:bak OR filetype:backup',
            f'intitle:"index of" site:{t}',
            f'site:{t} "Index of /" ".git"',
            f'site:{t} "Internal Server Error" OR "syntax error has occurred"',
        ],
        "Paneles admin": [
            f'site:{t} inurl:admin OR inurl:panel OR inurl:dashboard',
            f'site:{t} inurl:login OR inurl:wp-admin OR inurl:wp-login',
            f'site:{t} inurl:phpmyadmin OR inurl:adminer',
            f'site:{t} inurl:cpanel OR inurl:plesk OR inurl:webmail',
        ],
        "Subdominios / APIs": [
            f'site:*.{t}',
            f'inurl:{t} inurl:.git',
            f'site:{t} inurl:api OR inurl:swagger OR inurl:graphql OR inurl:v1',
            f'site:{t} intext:"sql syntax near" OR intext:"mysql_fetch_array"',
        ],
        "Cloud / Storage": [
            f'site:s3.amazonaws.com "{t}"',
            f'site:blob.core.windows.net "{t}"',
            f'site:storage.googleapis.com "{t}"',
            f'"{t}" site:buckets.grayhatwarfare.com',
        ],
    }

    return result
```

- [ ] **Step 2: Verificar hot-reload del servidor**

```
docker compose -f "c:/Users/MattLpzZ/Downloads/REPOSITORIOS/H4CK-OS/docker-compose.yml" logs core --tail=5
```
Expected: `Application startup complete.`

---

## Task 2: Backend — `_DEFAULT_CREDS`, `_CVE_TO_MSF`, `_attacker_profile()`

**Files:**
- Modify: `c:\Users\MattLpzZ\Downloads\REPOSITORIOS\H4CK-OS\core\server.py`

- [ ] **Step 1: Insertar constantes + `_attacker_profile` justo después de `_deep_intel` (antes de `_build_mission_report`)**

```python
_DEFAULT_CREDS = {
    "FTP":           [("anonymous", "anonymous"), ("admin", "admin"), ("ftp", "ftp")],
    "SSH":           [("root", "root"), ("root", ""), ("admin", "admin"), ("ubuntu", "ubuntu"), ("pi", "raspberry")],
    "Telnet":        [("admin", "admin"), ("root", "root"), ("", "")],
    "MySQL":         [("root", ""), ("root", "root"), ("admin", "admin")],
    "MSSQL":         [("sa", ""), ("sa", "sa"), ("admin", "admin")],
    "Redis":         [("", ""), ("default", ""), ("admin", "")],
    "MongoDB":       [("admin", "admin"), ("", "")],
    "Elasticsearch": [("elastic", "changeme"), ("elastic", ""), ("admin", "admin")],
    "VNC":           [("admin", "password"), ("", "password"), ("admin", "")],
    "RDP":           [("Administrator", ""), ("admin", "admin"), ("administrator", "password")],
    "PostgreSQL":    [("postgres", "postgres"), ("postgres", ""), ("admin", "admin")],
}

_CVE_TO_MSF = {
    "CVE-2017-0144":  ("exploit/windows/smb/ms17_010_eternalblue",        "EternalBlue — RCE en SMB sin autenticación (WannaCry/NotPetya)"),
    "CVE-2017-0145":  ("exploit/windows/smb/ms17_010_eternalblue",        "EternalBlue variant — misma familia"),
    "CVE-2019-0708":  ("exploit/windows/rdp/cve_2019_0708_bluekeep_rce",  "BlueKeep — RCE pre-auth en RDP"),
    "CVE-2021-44228": ("exploit/multi/http/log4shell_header_injection",    "Log4Shell — RCE via Log4j header injection"),
    "CVE-2021-26855": ("exploit/windows/http/exchange_proxylogon_rce",     "ProxyLogon — RCE en Microsoft Exchange"),
    "CVE-2020-1472":  ("exploit/windows/dcerpc/cve_2020_1472_zerologon",  "Zerologon — takeover de dominio AD sin creds"),
    "CVE-2018-13379": ("exploit/unix/http/fortios_path_traversal",         "FortiGate path traversal — extrae credenciales VPN"),
    "CVE-2022-26134": ("exploit/multi/http/atlassian_confluence_ognl_injection", "Confluence OGNL — RCE sin autenticación"),
    "CVE-2023-4966":  ("auxiliary/scanner/http/citrix_bleed",             "Citrix Bleed — robo de tokens de sesión"),
    "CVE-2023-22515": ("exploit/multi/http/confluence_create_admin",       "Confluence — creación de admin no autorizado"),
    "CVE-2022-22965": ("exploit/multi/http/spring4shell_tomcat_rce",       "Spring4Shell — RCE en Spring Framework"),
    "CVE-2021-34527": ("exploit/windows/smb/ms21_34527_printspooler_rce", "PrintNightmare — RCE / LPE en Windows"),
}

def _attacker_profile(mission: dict) -> dict:
    """Red team analysis: kill chain, default creds, MSF modules, phishing."""
    services = mission.get("services", [])
    cves     = mission.get("cves", [])
    web      = mission.get("web", {})
    osint    = mission.get("osint", {})
    intel    = mission.get("intel", {})
    domain   = mission.get("domain", "")
    target   = mission.get("target", "")
    ip       = osint.get("ip", "") or target

    profile = {
        "default_creds": [],
        "msf_modules":   [],
        "kill_chain":    [],
        "phishing":      [],
        "priority":      [],
    }

    # ── Credenciales por defecto ─────────────────────────────────────────────
    for svc in services:
        name = svc["service"]
        if name in _DEFAULT_CREDS and svc["risk"] in ("critical", "high"):
            profile["default_creds"].append({
                "port":    svc["port"],
                "service": name,
                "creds":   _DEFAULT_CREDS[name][:3],
            })

    # ── Módulos Metasploit por CVE ───────────────────────────────────────────
    for cve in cves:
        cve_id = cve.get("id", "")
        if cve_id in _CVE_TO_MSF:
            module, desc = _CVE_TO_MSF[cve_id]
            profile["msf_modules"].append({
                "cve":    cve_id,
                "module": module,
                "desc":   desc,
                "score":  cve["score"],
                "cmd":    f"use {module}\nset RHOSTS {ip}\nrun",
            })

    # ── Kill Chain ───────────────────────────────────────────────────────────
    steps = []
    n = 1

    steps.append({"n": n, "phase": "Reconocimiento",
                  "action": (f"OSINT completo: {len(osint.get('ports',[]))} puertos, "
                             f"org={osint.get('org','?')}, "
                             f"{len(intel.get('breaches',[]))} brechas históricas, "
                             f"{len(intel.get('github_hits',[]))} repos públicos con el dominio.")})
    n += 1

    if profile["msf_modules"]:
        m = profile["msf_modules"][0]
        steps.append({"n": n, "phase": "Acceso Inicial",
                      "action": (f"Explotar {m['cve']} (CVSS {m['score']}) con MSF: `{m['module']}`. "
                                 f"{m['desc']}.")})
        n += 1
    elif profile["default_creds"]:
        d = profile["default_creds"][0]
        c = d["creds"][0]
        steps.append({"n": n, "phase": "Acceso Inicial",
                      "action": (f"Probar credenciales por defecto en {d['service']}:{d['port']}. "
                                 f"Primero: {c[0]}:{c[1]}. "
                                 f"Si falla: credential stuffing con datos de brechas HIBP.")})
        n += 1
    elif intel.get("breaches"):
        b = intel["breaches"][0]
        steps.append({"n": n, "phase": "Acceso Inicial",
                      "action": (f"Credential stuffing: breach '{b['name']}' ({b['date']}) "
                                 f"expuso {b['count']:,} registros incluyendo "
                                 f"{', '.join(b['data_types'][:3])}. Usar contra login/VPN/email corporativo.")})
        n += 1
    elif web.get("findings"):
        steps.append({"n": n, "phase": "Acceso Inicial",
                      "action": (f"Explotar hallazgos web: {web['findings'][0]['detail']}. "
                                 f"Buscar SQLi/LFI/RCE en parámetros de la app.")})
        n += 1

    port_list = [s["port"] for s in services]
    if 445 in port_list:
        steps.append({"n": n, "phase": "Movimiento Lateral",
                      "action": "SMB (445) expuesto — PsExec/SMBExec post-compromiso, volcar NTLM hashes con Mimikatz, pass-the-hash."})
        n += 1
    elif 3389 in port_list:
        steps.append({"n": n, "phase": "Movimiento Lateral",
                      "action": "RDP (3389) expuesto — pass-the-hash o credenciales obtenidas para escritorio remoto."})
        n += 1

    if intel.get("github_hits"):
        steps.append({"n": n, "phase": "Exfiltración / Escalada",
                      "action": (f"{len(intel['github_hits'])} repos públicos en GitHub — "
                                 f"buscar hardcoded secrets, connection strings, AWS keys en el código.")})
        n += 1

    steps.append({"n": n, "phase": "Impacto",
                  "action": "Volcar BDs accesibles, establecer persistencia (cron/servicio), "
                            "exfiltrar datos de clientes, elevar a domain admin si es red corporativa."})

    profile["kill_chain"] = steps

    # ── Phishing vectors ─────────────────────────────────────────────────────
    if domain:
        profile["phishing"] = [
            {"type": "Spear Phishing",
             "vector": f"Email desde {domain.replace('.', '-')}.soporte-it.com simulando IT interno. "
                       f"Enlace a clon del portal de {domain} para captura de creds.",
             "target": f"Empleados (buscar en LinkedIn: '{domain}'  OR  site:linkedin.com '{domain}')"},
            {"type": "Vishing",
             "vector": f"Llamada simulando soporte técnico de {domain}. "
                       f"Pretexto: 'Detectamos acceso sospechoso, necesitamos verificar su cuenta VPN/email'.",
             "target": "Recepción, soporte, RRHH"},
        ]

    # ── Priority ─────────────────────────────────────────────────────────────
    if profile["msf_modules"]:
        m = profile["msf_modules"][0]
        profile["priority"].append(f"🔴 CVE explotable: {m['cve']} (CVSS {m['score']}) — ejecutar MSF inmediatamente")
    if profile["default_creds"]:
        d = profile["default_creds"][0]
        profile["priority"].append(f"🟠 Credenciales por defecto en {d['service']}:{d['port']} — probar primero")
    if intel.get("breaches"):
        profile["priority"].append(f"🟠 Credential stuffing: {len(intel['breaches'])} brechas HIBP disponibles")
    if intel.get("github_hits"):
        profile["priority"].append(f"🟡 {len(intel['github_hits'])} repos GitHub — revisar secrets hardcodeados")
    if web.get("findings"):
        profile["priority"].append(f"🟡 {len(web['findings'])} hallazgos web — explorar con dorks y manualmente")
    if intel.get("leaks"):
        profile["priority"].append(f"🟡 {len(intel['leaks'])} entradas en LeakIX — servicios potencialmente comprometidos")

    return profile
```

- [ ] **Step 2: Verificar hot-reload**

```
docker compose -f "c:/Users/MattLpzZ/Downloads/REPOSITORIOS/H4CK-OS/docker-compose.yml" logs core --tail=5
```
Expected: `Application startup complete.`

---

## Task 3: Backend — Actualizar `_build_mission_report` + endpoint SSE

**Files:**
- Modify: `c:\Users\MattLpzZ\Downloads\REPOSITORIOS\H4CK-OS\core\server.py`

- [ ] **Step 1: Añadir `intel` y `attack` a `_build_mission_report`**

Buscar la función `_build_mission_report` y reemplazarla completamente:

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
    intel      = data.get("intel", {})
    attack     = data.get("attack", {})
    score      = data.get("risk_score", 50)

    crit     = [c for c in cves if c["score"] >= 9]
    high     = [c for c in cves if 7 <= c["score"] < 9]
    crit_svc = [s for s in services if s["risk"] == "critical"]
    date_str = datetime.now().strftime("%Y-%m-%d %H:%M")

    lines = [
        f"# Informe de Auditoría de Seguridad — {target}",
        f"**Fecha:** {date_str}  |  **Score de Riesgo:** {score}/100",
        "", "---", "", "## Resumen Ejecutivo", "",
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

    # Priority attack vectors
    if attack.get("priority"):
        lines += ["", "**Vectores de ataque prioritarios:**"]
        for p in attack["priority"]:
            lines.append(f"- {p}")

    lines += ["", "---", "", "## 1. Información del Objetivo", ""]
    lines += [
        "| Campo | Valor |", "|-------|-------|",
        f"| IP | {osint.get('ip', 'N/A')} |",
        f"| Organización | {osint.get('org', 'N/A')} |",
        f"| País | {osint.get('country', 'N/A')} / {osint.get('city', 'N/A')} |",
        f"| ASN | {osint.get('asn', 'N/A')} |",
        f"| Pulsos OTX | {osint.get('pulses', 0)} |",
    ]
    if osint.get("hostnames"):
        lines.append(f"| Hostnames | {', '.join(osint['hostnames'][:5])} |")

    if subdomains:
        lines += ["", "---", "", "## 2. Subdominios Descubiertos", "",
                  f"Se encontraron **{len(subdomains)} subdominios**:", ""]
        for sub in subdomains[:20]:
            lines.append(f"- `{sub}`")
        if len(subdomains) > 20:
            lines.append(f"- *(+{len(subdomains)-20} más)*")

    if services:
        lines += ["", "---", "", "## 3. Servicios y Puertos Expuestos", "",
                  "| Puerto | Servicio | Riesgo | Banner |",
                  "|--------|----------|--------|--------|"]
        for s in services:
            rb = {"critical": "CRITICO", "high": "ALTO", "medium": "MEDIO", "low": "BAJO"}.get(s["risk"], s["risk"])
            lines.append(f"| {s['port']} | {s['service']} | {rb} | {s['banner'][:60]} |")

    if web.get("findings") or web.get("techs"):
        lines += ["", "---", "", "## 4. Análisis Web", ""]
        if web.get("techs"):
            lines.append(f"**Tecnologías:** {', '.join(web['techs'])}")
        if web.get("findings"):
            lines += ["", "**Hallazgos:**"]
            for f in web["findings"]:
                sev = {"critical": "[CRIT]", "high": "[HIGH]", "medium": "[MED]", "info": "[INFO]"}.get(f["severity"], "[?]")
                lines.append(f"- {sev} {f['detail']}")

    if cves:
        lines += ["", "---", "", "## 5. Vulnerabilidades (CVE)", "",
                  "| CVE | CVSS | Severidad | Descripción |",
                  "|-----|------|-----------|-------------|"]
        for c in cves:
            desc = (c["desc"][:80] + "...") if len(c.get("desc", "")) > 80 else c.get("desc", "")
            lines.append(f"| `{c['id']}` | **{c['score']}** | {c['severity']} | {desc} |")

    # Intel section
    if intel.get("breaches") or intel.get("github_hits") or intel.get("leaks"):
        lines += ["", "---", "", "## 6. Inteligencia de Amenazas (OSINT Profundo)", ""]
        if intel.get("breaches"):
            lines += [f"**Brechas de datos ({len(intel['breaches'])}):**", ""]
            for b in intel["breaches"]:
                lines.append(f"- **{b['name']}** ({b['date']}) — {b['count']:,} registros | "
                             f"Datos: {', '.join(b['data_types'][:3])}")
        if intel.get("leaks"):
            lines += ["", f"**LeakIX — Servicios expuestos ({len(intel['leaks'])}):**", ""]
            for l in intel["leaks"]:
                lines.append(f"- [{l['severity'].upper()}] {l['plugin']} en {l['host']}: {l['summary'][:100]}")
        if intel.get("github_hits"):
            lines += ["", f"**GitHub — Código público con el dominio ({len(intel['github_hits'])} repos):**", ""]
            for g in intel["github_hits"][:5]:
                lines.append(f"- `{g['repo']}` → [{g['file']}]({g['url']})")
        if intel.get("reverse_ip"):
            lines += ["", f"**Reverse IP — {len(intel['reverse_ip'])} dominios en el mismo servidor:**", ""]
            for d in intel["reverse_ip"][:10]:
                lines.append(f"- `{d}`")

    # Attack profile section
    if attack.get("kill_chain"):
        lines += ["", "---", "", "## 7. Vector de Ataque — Red Team Perspective", "",
                  "### Kill Chain (cómo un atacante comprometería este objetivo)", ""]
        for step in attack["kill_chain"]:
            lines.append(f"**Paso {step['n']} — {step['phase']}:** {step['action']}")
            lines.append("")
        if attack.get("msf_modules"):
            lines += ["### Módulos Metasploit listos para usar", ""]
            for m in attack["msf_modules"]:
                lines += [f"**{m['cve']}** (CVSS {m['score']}) — {m['desc']}", "",
                          "```", m["cmd"], "```", ""]
        if attack.get("default_creds"):
            lines += ["### Credenciales por defecto a probar", "",
                      "| Puerto | Servicio | Usuario | Password |",
                      "|--------|----------|---------|----------|"]
            for d in attack["default_creds"]:
                for u, p in d["creds"]:
                    lines.append(f"| {d['port']} | {d['service']} | `{u}` | `{p}` |")
        if attack.get("phishing"):
            lines += ["", "### Vectores de Ingeniería Social", ""]
            for ph in attack["phishing"]:
                lines += [f"**{ph['type']}:** {ph['vector']}", f"*Target:* {ph['target']}", ""]

    lines += ["", "---", "", "## 8. Recomendaciones", ""]
    recs = []
    if crit_svc:
        ports_str = ", ".join(str(s["port"]) for s in crit_svc)
        recs.append(f"1. **Cerrar/restringir** puertos críticos: {ports_str} — limitar por IP o VPN.")
    if crit:
        recs.append(f"2. **Parchear inmediatamente** {len(crit)} vulnerabilidades críticas.")
    if web.get("findings"):
        recs.append("3. **Implementar cabeceras HTTP** (HSTS, CSP, X-Frame-Options).")
    if intel.get("breaches"):
        recs.append(f"4. **Rotar credenciales** — {len(intel['breaches'])} brechas históricas con datos del dominio.")
    if intel.get("github_hits"):
        recs.append(f"5. **Auditar repositorios** GitHub — {len(intel['github_hits'])} repos públicos exponen el dominio.")
    if not recs:
        recs.append("1. Mantener sistemas actualizados y monitorizar superficie de ataque continuamente.")
    lines += recs

    lines += ["", "---", "", f"*Generado por H4CK-OS Mission Orchestrator · {date_str}*"]
    return "\n".join(lines)
```

- [ ] **Step 2: Actualizar `/api/mission/start` — añadir fases INTEL y ATTACK**

En el endpoint `mission_start`, buscar el bloque del dict inicial:
```python
        mission = {"target": target, "instruction": instr,
                   "osint": {}, "subdomains": [], "services": [],
                   "web": {}, "cves": [], "risk_score": 50}
```

Reemplazarlo con:
```python
        mission = {"target": target, "instruction": instr,
                   "osint": {}, "subdomains": [], "services": [],
                   "web": {}, "cves": [], "intel": {}, "attack": {},
                   "domain": "", "risk_score": 50}
```

- [ ] **Step 3: Guardar `domain` en mission para que `_attacker_profile` lo use**

Buscar en el endpoint estas líneas:
```python
        resolved = await loop.run_in_executor(_executor, lambda: _resolve_target(target))
        domain   = resolved["domain"]
        ip       = resolved["ip"]
```

Reemplazar con:
```python
        resolved        = await loop.run_in_executor(_executor, lambda: _resolve_target(target))
        domain          = resolved["domain"]
        ip              = resolved["ip"]
        mission["domain"] = domain or ""
```

- [ ] **Step 4: Insertar fase INTEL en el pipeline — después de subdomains, antes de ports**

Buscar en el endpoint:
```python
        raw_ports = mission["osint"].get("ports", [])
```

Insertar ANTES de esa línea:

```python
        # ── Phase: Deep Intel ──────────────────────────────────────────────
        yield evt("intel", "running",
                  "Consultando HIBP, LeakIX, GitHub, URLScan, Wayback, Reverse IP...")
        intel_data = await loop.run_in_executor(
            _executor, lambda: _deep_intel(domain or "", ip or "")
        )
        mission["intel"] = intel_data
        hits = (len(intel_data["breaches"]) + len(intel_data["github_hits"]) +
                len(intel_data["leaks"]))
        yield evt("intel", "done",
                  f"{hits} hallazgos — {len(intel_data['breaches'])} brechas, "
                  f"{len(intel_data['github_hits'])} repos GitHub, "
                  f"{len(intel_data['wayback'])} URLs históricas, "
                  f"{len(intel_data['dorks'])} categorías de dorks",
                  {"intel": intel_data})

```

- [ ] **Step 5: Insertar fase ATTACK después de CVEs, antes del risk score**

Buscar en el endpoint:
```python
        score = 100
        score -= sum(1 for c in mission["cves"] if c["score"] >= 9) * 18
```

Insertar ANTES:

```python
        # ── Phase: Attack Profile ─────────────────────────────────────────
        yield evt("attack", "running", "Construyendo perfil de atacante y kill chain...")
        attack_data = await loop.run_in_executor(
            _executor, lambda: _attacker_profile(mission)
        )
        mission["attack"] = attack_data
        yield evt("attack", "done",
                  f"Kill chain de {len(attack_data['kill_chain'])} pasos — "
                  f"{len(attack_data['msf_modules'])} módulos MSF, "
                  f"{len(attack_data['default_creds'])} servicios con creds por defecto",
                  {"attack": attack_data})

```

- [ ] **Step 6: Actualizar risk score para incluir intel**

Buscar:
```python
        if mission["osint"].get("pulses", 0) > 10:
            score -= 15
        mission["risk_score"] = max(0, min(100, round(score)))
```

Reemplazar con:
```python
        if mission["osint"].get("pulses", 0) > 10:
            score -= 15
        score -= len(mission["intel"].get("breaches", [])) * 5
        score -= min(len(mission["intel"].get("github_hits", [])) * 3, 15)
        score -= len(mission["intel"].get("leaks", [])) * 8
        mission["risk_score"] = max(0, min(100, round(score)))
```

- [ ] **Step 7: Verificar hot-reload sin errores**

```
docker compose -f "c:/Users/MattLpzZ/Downloads/REPOSITORIOS/H4CK-OS/docker-compose.yml" logs core --tail=10
```
Expected: `Application startup complete.`

---

## Task 4: Frontend — PHASE_LABELS + Dork Arsenal + Attack Profile UI

**Files:**
- Modify: `c:\Users\MattLpzZ\Downloads\REPOSITORIOS\H4CK-OS\netscope\src\pages\MissionPanel.jsx`

- [ ] **Step 1: Añadir INTEL y ATTACK a `PHASE_LABELS`**

Buscar:
```jsx
const PHASE_LABELS = {
  osint:      { label: "OSINT",        icon: "🔍", color: "#0a84ff" },
```

Reemplazar el objeto completo:
```jsx
const PHASE_LABELS = {
  osint:      { label: "OSINT",        icon: "🔍", color: "#0a84ff" },
  dns:        { label: "DNS",          icon: "🌐", color: "#0a84ff" },
  subdomains: { label: "Subdominios",  icon: "🕸", color: "#bf5af2" },
  intel:      { label: "Deep Intel",   icon: "🕵", color: "#ff9f0a" },
  ports:      { label: "Puertos",      icon: "⬡",  color: "#32d74b" },
  web:        { label: "Web",          icon: "🌍", color: "#ffd60a" },
  cves:       { label: "CVEs",         icon: "⚠",  color: "#ff6b35" },
  attack:     { label: "Attack Profile", icon: "⚔", color: "#ff2d55" },
  report:     { label: "Reporte",      icon: "📄", color: "#32d74b" },
  error:      { label: "Error",        icon: "✕",  color: "#ff2d55" },
};
```

- [ ] **Step 2: Añadir estado para intel y attack en MissionPanel**

Buscar:
```jsx
  const [savedPath,   setSavedPath]   = useState("");
  const [exportFmt,   setExportFmt]   = useState(null);
```

Reemplazar con:
```jsx
  const [savedPath,   setSavedPath]   = useState("");
  const [exportFmt,   setExportFmt]   = useState(null);
  const [intelData,   setIntelData]   = useState(null);
  const [attackData,  setAttackData]  = useState(null);
  const [activeTab,   setActiveTab]   = useState("report");
```

- [ ] **Step 3: Añadir handlers SSE para intel y attack en `startMission`**

Buscar dentro del SSE loop:
```jsx
          if (data.type === "mission_event") {
            upsertPhase(data.phase, data.status, data.msg);
            if (data.data?.report) {
              setReport(data.data.report);
              setSavedPath(data.data.path || "");
            }
          } else if (data.type === "mission_complete") {
```

Reemplazar con:
```jsx
          if (data.type === "mission_event") {
            upsertPhase(data.phase, data.status, data.msg);
            if (data.data?.report) {
              setReport(data.data.report);
              setSavedPath(data.data.path || "");
            }
            if (data.data?.intel)  setIntelData(data.data.intel);
            if (data.data?.attack) setAttackData(data.data.attack);
          } else if (data.type === "mission_complete") {
```

- [ ] **Step 4: Añadir reset de intel/attack en `startMission` (donde resetea estado)**

Buscar:
```jsx
    setReport(null);
    setScore(null);
    setSavedPath("");
```

Reemplazar con:
```jsx
    setReport(null);
    setScore(null);
    setSavedPath("");
    setIntelData(null);
    setAttackData(null);
    setActiveTab("report");
```

- [ ] **Step 5: Reemplazar el panel derecho completo con tabs (Report / Intel / Attack)**

Buscar el bloque `{/* RIGHT — Report viewer */}` completo (desde `<div style={{ flex: 1, display: "flex", flexDirection: "column"` hasta el cierre del div del panel derecho) y reemplazarlo con:

```jsx
        {/* RIGHT — Tabbed panel */}
        <div style={{ flex: 1, display: "flex", flexDirection: "column", overflow: "hidden" }}>

          {/* Tab bar */}
          {(report || intelData || attackData) && (
            <div style={{ display: "flex", borderBottom: "1px solid #0e1424", flexShrink: 0 }}>
              {[
                ["report", "📄 Reporte",     !!report],
                ["intel",  "🕵 Deep Intel",  !!intelData],
                ["attack", "⚔ Attack",       !!attackData],
              ].map(([id, label, available]) => available && (
                <button key={id} onClick={() => setActiveTab(id)}
                        style={{ padding: "8px 14px", fontSize: 8, letterSpacing: 1,
                                 background: activeTab === id ? "#0a0e18" : "transparent",
                                 border: "none", borderBottom: activeTab === id ? "2px solid #ff2d55" : "2px solid transparent",
                                 color: activeTab === id ? "#e5e5e7" : "#4a5568",
                                 cursor: "pointer", fontFamily: "inherit" }}>
                  {label}
                </button>
              ))}
            </div>
          )}

          {/* REPORT TAB */}
          {activeTab === "report" && report && (
            <>
              <div style={{ padding: "8px 14px", borderBottom: "1px solid #0e1424",
                            display: "flex", alignItems: "center", gap: 8, flexShrink: 0 }}>
                <span style={{ fontSize: 7, color: "#32d74b", letterSpacing: 2, flex: 1 }}>
                  ✓ INFORME — {savedPath.split(/[\\/]/).pop() || ""}
                </span>
                {[["TXT","txt"],["PDF","pdf"],["Word","docx"]].map(([label, fmt]) => (
                  <button key={fmt} onClick={() => exportReport(fmt)} disabled={exportFmt !== null}
                          style={{ background: "#0a0e18", border: "1px solid #12182a",
                                   borderRadius: 5, color: exportFmt === fmt ? "#32d74b" : "#4a5568",
                                   fontSize: 8, padding: "4px 10px", cursor: "pointer" }}>
                    {exportFmt === fmt ? "..." : `⬇ ${label}`}
                  </button>
                ))}
              </div>
              <div style={{ flex: 1, overflowY: "auto", padding: "16px 20px" }}>
                <pre style={{ fontSize: 9, color: "#8a9bb0", lineHeight: 1.8,
                              whiteSpace: "pre-wrap", wordBreak: "break-word",
                              fontFamily: "inherit", margin: 0 }}>{report}</pre>
              </div>
            </>
          )}

          {/* INTEL TAB */}
          {activeTab === "intel" && intelData && (
            <div style={{ flex: 1, overflowY: "auto", padding: "14px 16px" }}>

              {/* Dork Arsenal */}
              {Object.keys(intelData.dorks || {}).length > 0 && (
                <div style={{ marginBottom: 20 }}>
                  <div style={{ fontSize: 8, color: "#ff9f0a", letterSpacing: 2, fontWeight: 700, marginBottom: 10 }}>
                    🎯 DORK ARSENAL — CLICK PARA ABRIR EN GOOGLE
                  </div>
                  {Object.entries(intelData.dorks).map(([cat, dorks]) => (
                    <div key={cat} style={{ marginBottom: 12 }}>
                      <div style={{ fontSize: 7, color: "#4a5568", letterSpacing: 1.5, marginBottom: 6 }}>{cat.toUpperCase()}</div>
                      <div style={{ display: "flex", flexWrap: "wrap", gap: 4 }}>
                        {dorks.map((d, i) => (
                          <button key={i}
                            onClick={() => window.open(`https://www.google.com/search?q=${encodeURIComponent(d)}`, "_blank")}
                            title={d}
                            style={{ background: "#0a0e18", border: "1px solid #1a2035",
                                     borderRadius: 4, color: "#6a7585", fontSize: 7,
                                     padding: "3px 8px", cursor: "pointer", maxWidth: 260,
                                     overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap",
                                     textAlign: "left" }}>
                            {d.length > 45 ? d.slice(0,45)+"…" : d}
                          </button>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              )}

              {/* Breaches */}
              {intelData.breaches?.length > 0 && (
                <div style={{ marginBottom: 16 }}>
                  <div style={{ fontSize: 8, color: "#ff2d55", letterSpacing: 2, fontWeight: 700, marginBottom: 8 }}>
                    💧 BRECHAS HIBP ({intelData.breaches.length})
                  </div>
                  {intelData.breaches.map((b, i) => (
                    <div key={i} style={{ background: "#0a0e18", border: "1px solid #1a0a0e",
                                          borderRadius: 6, padding: "8px 10px", marginBottom: 6 }}>
                      <div style={{ fontSize: 9, color: "#ff2d55", fontWeight: 700 }}>{b.name}</div>
                      <div style={{ fontSize: 8, color: "#6a7585", marginTop: 2 }}>
                        {b.date} · {(b.count||0).toLocaleString()} registros · {(b.data_types||[]).join(", ")}
                      </div>
                    </div>
                  ))}
                </div>
              )}

              {/* GitHub hits */}
              {intelData.github_hits?.length > 0 && (
                <div style={{ marginBottom: 16 }}>
                  <div style={{ fontSize: 8, color: "#ffd60a", letterSpacing: 2, fontWeight: 700, marginBottom: 8 }}>
                    🐙 GITHUB — CÓDIGO PÚBLICO ({intelData.github_hits.length})
                  </div>
                  {intelData.github_hits.map((g, i) => (
                    <div key={i} style={{ background: "#0a0e18", border: "1px solid #1a180a",
                                          borderRadius: 6, padding: "8px 10px", marginBottom: 6 }}>
                      <a href={g.url} target="_blank" rel="noreferrer"
                         style={{ fontSize: 9, color: "#ffd60a", textDecoration: "none" }}>
                        {g.repo} → {g.file}
                      </a>
                      <div style={{ fontSize: 7, color: "#4a5568", marginTop: 2 }}>{g.path}</div>
                    </div>
                  ))}
                </div>
              )}

              {/* LeakIX */}
              {intelData.leaks?.length > 0 && (
                <div style={{ marginBottom: 16 }}>
                  <div style={{ fontSize: 8, color: "#ff6b35", letterSpacing: 2, fontWeight: 700, marginBottom: 8 }}>
                    💧 LEAKIX — SERVICIOS EXPUESTOS ({intelData.leaks.length})
                  </div>
                  {intelData.leaks.map((l, i) => (
                    <div key={i} style={{ background: "#0a0e18", border: "1px solid #1a100a",
                                          borderRadius: 6, padding: "8px 10px", marginBottom: 6 }}>
                      <div style={{ fontSize: 9, color: "#ff6b35" }}>[{(l.severity||"").toUpperCase()}] {l.plugin} — {l.host}</div>
                      <div style={{ fontSize: 8, color: "#6a7585", marginTop: 2 }}>{l.summary}</div>
                    </div>
                  ))}
                </div>
              )}

              {/* Wayback */}
              {intelData.wayback?.length > 0 && (
                <div style={{ marginBottom: 16 }}>
                  <div style={{ fontSize: 8, color: "#bf5af2", letterSpacing: 2, fontWeight: 700, marginBottom: 8 }}>
                    🕰 WAYBACK — URLS HISTÓRICAS ({intelData.wayback.length})
                  </div>
                  {intelData.wayback.slice(0,10).map((w, i) => (
                    <div key={i} style={{ fontSize: 8, color: "#6a7585", padding: "2px 0",
                                          borderBottom: "1px solid #0a0e18" }}>
                      <span style={{ color: "#4a5568", marginRight: 8 }}>{w.date}</span>{w.url}
                    </div>
                  ))}
                </div>
              )}

              {/* Reverse IP */}
              {intelData.reverse_ip?.length > 0 && (
                <div style={{ marginBottom: 16 }}>
                  <div style={{ fontSize: 8, color: "#32d74b", letterSpacing: 2, fontWeight: 700, marginBottom: 8 }}>
                    🔄 REVERSE IP — MISMO SERVIDOR ({intelData.reverse_ip.length})
                  </div>
                  <div style={{ display: "flex", flexWrap: "wrap", gap: 4 }}>
                    {intelData.reverse_ip.map((d, i) => (
                      <span key={i} style={{ background: "#0a0e18", border: "1px solid #0a180e",
                                             borderRadius: 4, padding: "2px 8px",
                                             fontSize: 8, color: "#32d74b" }}>{d}</span>
                    ))}
                  </div>
                </div>
              )}

            </div>
          )}

          {/* ATTACK TAB */}
          {activeTab === "attack" && attackData && (
            <div style={{ flex: 1, overflowY: "auto", padding: "14px 16px" }}>

              {/* Priority */}
              {attackData.priority?.length > 0 && (
                <div style={{ marginBottom: 20 }}>
                  <div style={{ fontSize: 8, color: "#ff2d55", letterSpacing: 2, fontWeight: 700, marginBottom: 8 }}>
                    ⚡ PRIORIDAD DE ATAQUE
                  </div>
                  {attackData.priority.map((p, i) => (
                    <div key={i} style={{ fontSize: 9, color: "#8a9bb0", padding: "4px 0",
                                          borderBottom: "1px solid #0a0e18" }}>{p}</div>
                  ))}
                </div>
              )}

              {/* Kill Chain */}
              {attackData.kill_chain?.length > 0 && (
                <div style={{ marginBottom: 20 }}>
                  <div style={{ fontSize: 8, color: "#ff2d55", letterSpacing: 2, fontWeight: 700, marginBottom: 10 }}>
                    ⚔ KILL CHAIN
                  </div>
                  {attackData.kill_chain.map((step, i) => (
                    <div key={i} style={{ display: "flex", gap: 10, marginBottom: 10 }}>
                      <div style={{ width: 22, height: 22, borderRadius: "50%",
                                    background: "#ff2d5518", border: "1px solid #ff2d5540",
                                    display: "flex", alignItems: "center", justifyContent: "center",
                                    flexShrink: 0, fontSize: 8, color: "#ff2d55", fontWeight: 700 }}>
                        {step.n}
                      </div>
                      <div>
                        <div style={{ fontSize: 8, color: "#ff2d55", fontWeight: 700, marginBottom: 2 }}>
                          {step.phase}
                        </div>
                        <div style={{ fontSize: 9, color: "#8a9bb0", lineHeight: 1.5 }}>{step.action}</div>
                      </div>
                    </div>
                  ))}
                </div>
              )}

              {/* MSF Modules */}
              {attackData.msf_modules?.length > 0 && (
                <div style={{ marginBottom: 20 }}>
                  <div style={{ fontSize: 8, color: "#ff6b35", letterSpacing: 2, fontWeight: 700, marginBottom: 8 }}>
                    💥 METASPLOIT MODULES
                  </div>
                  {attackData.msf_modules.map((m, i) => (
                    <div key={i} style={{ background: "#0a0e18", border: "1px solid #1a100a",
                                          borderRadius: 6, padding: "10px 12px", marginBottom: 8 }}>
                      <div style={{ fontSize: 9, color: "#ff6b35", fontWeight: 700, marginBottom: 4 }}>
                        {m.cve} (CVSS {m.score}) — {m.desc}
                      </div>
                      <pre style={{ fontSize: 8, color: "#32d74b", background: "#060810",
                                    border: "1px solid #0a180e", borderRadius: 4,
                                    padding: "6px 8px", margin: 0, whiteSpace: "pre-wrap" }}>
                        {m.cmd}
                      </pre>
                    </div>
                  ))}
                </div>
              )}

              {/* Default Creds */}
              {attackData.default_creds?.length > 0 && (
                <div style={{ marginBottom: 20 }}>
                  <div style={{ fontSize: 8, color: "#ffd60a", letterSpacing: 2, fontWeight: 700, marginBottom: 8 }}>
                    🔑 CREDENCIALES POR DEFECTO
                  </div>
                  {attackData.default_creds.map((d, i) => (
                    <div key={i} style={{ marginBottom: 8 }}>
                      <div style={{ fontSize: 8, color: "#ffd60a", marginBottom: 4 }}>
                        {d.service}:{d.port}
                      </div>
                      {d.creds.map(([u, p], j) => (
                        <div key={j} style={{ fontSize: 8, color: "#6a7585", fontFamily: "monospace",
                                              padding: "2px 0" }}>
                          usuario: <span style={{ color: "#32d74b" }}>{u || "(vacío)"}</span>
                          {" "}/ pass: <span style={{ color: "#32d74b" }}>{p || "(vacío)"}</span>
                        </div>
                      ))}
                    </div>
                  ))}
                </div>
              )}

              {/* Phishing */}
              {attackData.phishing?.length > 0 && (
                <div style={{ marginBottom: 20 }}>
                  <div style={{ fontSize: 8, color: "#bf5af2", letterSpacing: 2, fontWeight: 700, marginBottom: 8 }}>
                    🎣 INGENIERÍA SOCIAL
                  </div>
                  {attackData.phishing.map((ph, i) => (
                    <div key={i} style={{ background: "#0a0e18", border: "1px solid #150a1a",
                                          borderRadius: 6, padding: "8px 10px", marginBottom: 8 }}>
                      <div style={{ fontSize: 9, color: "#bf5af2", fontWeight: 700, marginBottom: 4 }}>{ph.type}</div>
                      <div style={{ fontSize: 9, color: "#8a9bb0", marginBottom: 4 }}>{ph.vector}</div>
                      <div style={{ fontSize: 7, color: "#4a5568" }}>🎯 {ph.target}</div>
                    </div>
                  ))}
                </div>
              )}

            </div>
          )}

          {/* Empty state */}
          {!report && !intelData && !attackData && (
            <div style={{ flex: 1, display: "flex", alignItems: "center", justifyContent: "center",
                          flexDirection: "column", gap: 10, opacity: 0.2 }}>
              <div style={{ fontSize: 48, color: "#ff2d55" }}>◎</div>
              <div style={{ fontSize: 8, color: "#4a5568", letterSpacing: 3 }}>RESULTADOS APARECERÁN AQUÍ</div>
            </div>
          )}
        </div>
```

- [ ] **Step 6: Verificar que Vite hot-reloads sin errores de sintaxis**

Revisar `http://localhost:4200` — debe cargar sin errores en consola del browser.

---

## Self-Review

### Spec coverage
- ✓ HIBP breaches por dominio → Task 1 `_deep_intel`
- ✓ LeakIX servicios expuestos → Task 1
- ✓ GitHub Search código público → Task 1
- ✓ URLScan.io historial → Task 1
- ✓ Wayback CDX URLs históricas → Task 1
- ✓ Reverse IP HackerTarget → Task 1
- ✓ Arsenal de dorks 5 categorías × 4-6 dorks → Task 1
- ✓ `_DEFAULT_CREDS` para 11 servicios → Task 2
- ✓ `_CVE_TO_MSF` para 12 CVEs críticos → Task 2
- ✓ Kill chain narrativo → Task 2 `_attacker_profile`
- ✓ Módulos MSF por CVE → Task 2
- ✓ Vectores phishing → Task 2
- ✓ Priority ranking → Task 2
- ✓ Reporte actualizado con secciones Intel + Attack → Task 3
- ✓ Fase INTEL en SSE pipeline → Task 3
- ✓ Fase ATTACK en SSE pipeline → Task 3
- ✓ Risk score penaliza breaches + github + leaks → Task 3
- ✓ PHASE_LABELS con INTEL + ATTACK → Task 4
- ✓ Dork Arsenal como botones clickeables → Task 4
- ✓ Tab INTEL con breaches, github, leaks, wayback, reverse IP → Task 4
- ✓ Tab ATTACK con kill chain, MSF commands, default creds, phishing → Task 4

### Placeholder scan
Sin TBDs. Todo tiene código completo.

### Type consistency
- `_deep_intel()` devuelve `{breaches, leaks, github_hits, urlscans, wayback, reverse_ip, dorks}` — usado en `_attacker_profile(mission)` via `mission["intel"]` y en `_build_mission_report(data)` via `data["intel"]`
- `_attacker_profile(mission)` devuelve `{default_creds, msf_modules, kill_chain, phishing, priority}` — guardado en `mission["attack"]`, pasado a `_build_mission_report(data)` via `data["attack"]`
- SSE emite `data.data.intel` y `data.data.attack` — frontend los captura en `setIntelData` y `setAttackData`
- `mission["domain"]` asignado en Step 3 de Task 3 — consumido por `_attacker_profile` via `mission.get("domain", "")`
