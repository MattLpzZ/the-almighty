# H4CK-OS — Target Board + Interconexión de Tools + 7 Nuevas Tools

**Date:** 2026-06-01  
**Status:** Approved  
**Builds on:** `2026-06-01-workspace-unified-design.md` (WorkspaceContext base + Footer + background mounting)

---

## Objetivo

Expandir el WorkspaceContext existente en un **Target Board completo** — un drawer lateral persistente que acumula todos los activos descubiertos (IPs, puertos, CVEs, credenciales, hallazgos, sesiones) — y conectar todas las tools con botones `+ Board` y `Send to ▸` para eliminar el copy-paste manual entre herramientas. Además, agregar 7 tools nuevas que siguen el mismo patrón.

---

## Arquitectura general

```
WorkspaceContext (expandido)
    │
    ├── targets[]    → IPs y dominios descubiertos
    ├── ports[]      → puertos abiertos por target
    ├── cves[]       → vulnerabilidades con CVSS y módulo MSF
    ├── creds[]      → credenciales encontradas/testeadas
    ├── findings[]   → hallazgos web (XSS, SQLi, SSRF, etc.)
    └── sessions[]   → shells activas (ya existe)
    (+ activeTarget, events[], recommendations[] del spec anterior)

Target Board Drawer (nuevo componente)
    → Drawer colapsable lado derecho, fixed, z-50
    → Tabs: Targets | Ports | CVEs | Creds | Findings | Sessions
    → Botón toggle en el header global (ícono escudo/tablero)

Cada tool existente y nueva
    → Botón "+ Board" en cada resultado relevante
    → Dropdown "Send to ▸" con tools compatibles por tipo de dato
    → Botón "⬇ Import from Board" en campo de input principal
```

---

## 1. WorkspaceContext — modelo de datos expandido

El spec anterior define `activeTarget`, `targets`, `sessions`, `loot`, `events`, `recommendations`. Se extiende así:

```js
// Tipos nuevos
ports: [
  { id, targetId, port, service, state, protocol }
],
cves: [
  { id, targetId, cveId, cvss, severity, description, msfModule }
],
creds: [
  { id, targetId, user, pass, service, port, valid }
],
findings: [
  { id, targetId, type, url, payload, severity, detail }
  // type: "xss" | "sqli" | "ssrf" | "cors" | "lfi" | "rce" | "open-redirect"
],

// Acciones nuevas
addPort(port),
addCve(cve),
addCred(cred),
addFinding(finding),
removeItem(type, id),
clearBoard(),
```

**Persistencia:** `localStorage` bajo la key `h4ck_board`. Se hidrata al montar WorkspaceContext. Sin backend adicional.

---

## 2. Target Board Drawer (`src/components/TargetBoard.jsx`)

Componente fixed en lado derecho. Ancho: 360px expandido, 40px colapsado (solo ícono).

### Layout

```
[≡ Target Board]  [X cerrar]
[Targets][Ports][CVEs][Creds][Findings][Sessions]
──────────────────────────────────────────────────
Tab activo muestra lista de items

Cada item:
  ┌──────────────────────────────────┐
  │ 192.168.1.50  [netscope]         │
  │ [Send to ▸] [✕ quitar]           │
  └──────────────────────────────────┘
```

### Comportamiento Send to por tab

| Tab | Item | "Send to" options |
|-----|------|-------------------|
| Targets (IP) | IP | NetScope, VulnScanner, WebRecon, DirFuzzer, BruteForce |
| Targets (domain) | dominio | WebRecon, DirFuzzer, SQLiTester, XSSTester |
| Ports | puerto + servicio | BruteForce (SSH/FTP), MSFConsole (SMB/RDP+CVE) |
| CVEs | CVE ID + módulo | MSFConsole, PayloadGen |
| Creds | user:pass + service | BruteForce (validate), MSFConsole |
| Findings (URL) | URL + tipo | HTTPRepeater, SQLiTester, XSSTester, SSRFChecker |
| Findings (XSS) | payload | PayloadGen |
| Sessions | sesión | ShellManager |

Al hacer click en "Send to X":
1. Navega a esa tool (via `launchTool(toolId)` del spec anterior)
2. Pre-llena el input principal con el valor relevante del item

---

## 3. Botones en tools existentes

### Patrón estándar (aplicar en: NetScope, VulnScanner, WebRecon, DirFuzzer, SQLiTester, BruteForce, MSFConsole, BreachScope)

Cada resultado relevante muestra dos botones inline:

```jsx
<button onClick={() => addTarget({ value: ip, type: 'ip', addedFrom: 'netscope' })}>
  + Board
</button>
<DropdownMenu label="Send to ▸" options={sendToOptions(item)} />
```

**Reglas de qué agregar por tool:**

| Tool | Qué agrega al Board |
|------|---------------------|
| NetScope | IP → targets, puertos → ports, CVEs → cves |
| VulnScanner | CVEs → cves, puertos → ports |
| WebRecon | subdomains → targets, tech/hallazgos → findings |
| DirFuzzer | URLs de admin/login encontradas → findings |
| SQLiTester | SQLi confirmado → findings |
| BruteForce | credenciales válidas → creds |
| MSFConsole | sesiones abiertas → sessions |
| BreachScope | credenciales de breach → creds |

### Import from Board

En el campo de input principal de cada tool, un ícono `⬇` abre un mini dropdown con los targets/items relevantes del board para ese tipo de tool. Click en un item lo pega en el input.

---

## 4. Siete tools nuevas

Todas siguen el mismo patrón UI:
1. Input (target/URL + opciones)
2. Botón RUN / ABORT (AbortController sobre SSE o fetch)
3. Output terminal (resultados)
4. Botones `+ Board` y `Send to ▸` en cada hallazgo

### 4.1 XSS Tester (`src/pages/XSSTester.jsx`)

**Propósito:** Inyectar payloads XSS en parámetros de una URL y detectar reflejo.

**Backend:** `POST /api/tools/xss`
```python
# Input: { url, params[], method }
# Lógica: para cada param, inyectar ~15 payloads (script, img, svg, event handlers)
# Detectar si payload aparece sin encode en respuesta
# Output: { param, payload, reflected: bool, context }
```
Herramienta: Python requests manual (no requiere tool externa nueva).

**Board:** Hallazgos XSS confirmados → `findings` con `type: "xss"`.

---

### 4.2 SSRF / CORS Checker (`src/pages/SSRFChecker.jsx`)

**Propósito:** Detectar SSRF y misconfiguraciones CORS.

**Backend:** `POST /api/tools/ssrf`
```python
# SSRF: intentar que el target haga request a URLs internas (127.0.0.1, 169.254.x, file://)
# CORS: enviar request con Origin: evil.com, verificar Access-Control-Allow-Origin en response
# Output: { ssrf_vulnerable, cors_misconfigured, details }
```

**Board:** SSRF/CORS confirmados → `findings` con `type: "ssrf"` o `"cors"`.

---

### 4.3 JWT Analyzer (`src/pages/JWTAnalyzer.jsx`)

**Propósito:** Decodificar JWTs, detectar algoritmo `none`, brute-force del secret.

**Backend:** `POST /api/tools/jwt`
```python
# Input: { token, mode: "decode"|"none-attack"|"bruteforce", wordlist? }
# decode: base64 decode header+payload, mostrar claims
# none-attack: reemplazar alg=none, firmar sin secret
# bruteforce: probar wordlist contra HMAC-SHA256
# Output: { header, payload, vulnerable, cracked_secret? }
```

**Board:** Secret crackeado → `creds` con `service: "jwt"`.

---

### 4.4 Hash Cracker (`src/pages/HashCracker.jsx`)

**Propósito:** Identificar tipo de hash y crackear via wordlist.

**Backend:** `POST /api/tools/hash`
```python
# Input: { hash, wordlist: "rockyou"|"custom" }
# Detectar tipo: MD5 (32), SHA1 (40), SHA256 (64), bcrypt ($2b$), NTLM
# Crackear: hashlib comparison en loop contra wordlist
# Para bcrypt: usar passlib
# Output stream: progress%, cracked?
```
Wordlist rockyou debe estar en el container Docker en `/opt/wordlists/rockyou.txt`.

**Board:** Hash crackeado → `creds` con `service: "hash"`.

---

### 4.5 Encoder / Decoder (`src/pages/EncoderDecoder.jsx`)

**Propósito:** Utility tool para transformaciones de encoding comunes.

**Completamente frontend** — sin backend:
- Base64 encode/decode
- URL encode/decode
- HTML entity encode/decode
- Hex encode/decode
- ROT13
- JWT decode (base64 de header y payload)
- Unicode escape/unescape

UI: textarea input → seleccionar operación → output instantáneo. Sin SSE.

**Board:** No agrega items al board (utility tool).

---

### 4.6 HTTP Repeater (`src/pages/HTTPRepeater.jsx`)

**Propósito:** Enviar requests HTTP custom con control total (método, headers, body) y ver respuesta raw — mini Burp Repeater.

**Backend:** `POST /api/tools/repeater`
```python
# Input: { method, url, headers: {}, body, follow_redirects }
# Ejecutar via httpx o requests
# Output: { status_code, response_headers, body, time_ms, redirect_chain }
```

UI:
- Panel izquierdo: editor de request (método dropdown, URL, headers key-value, body textarea)
- Panel derecho: respuesta (status badge, headers, body con syntax highlight)
- Botón "Send" — no streaming, response directa
- Historial de últimas 20 requests (localStorage)

**Board:** URLs interesantes → `findings` via botón manual.

---

### 4.7 API Fuzzer (`src/pages/APIFuzzer.jsx`)

**Propósito:** Enumerar endpoints REST de una API, detectar respuestas 200/403/500.

**Backend:** `POST /api/tools/apifuzz` (SSE stream)
```python
# Input: { base_url, wordlist: "api-endpoints"|"custom", methods: ["GET","POST"] }
# Probar cada word como /{word}, registrar status codes
# Detectar: 200 (found), 403 (forbidden/exists), 500 (error → posible vuln)
# Output stream: { path, method, status, size, time_ms }
```
Wordlist de endpoints API (~500 paths comunes: `/api/v1/users`, `/admin`, `/swagger`, etc.) incluida en el container.

**Board:** Endpoints 200/403 encontrados → `findings` con `type: "api-endpoint"`.

---

## 5. Backend — endpoints nuevos en server.py

```python
POST /api/tools/xss         # XSS payload tester
POST /api/tools/ssrf        # SSRF + CORS checker
POST /api/tools/jwt         # JWT decode/attack/bruteforce
POST /api/tools/hash        # Hash identifier + cracker (SSE)
POST /api/tools/repeater    # HTTP request sender
POST /api/tools/apifuzz     # API endpoint fuzzer (SSE)
```

Encoder/Decoder es 100% frontend, no requiere endpoint.

---

## 6. Frontend — nuevas entradas en PAGES (OSShell.jsx)

```js
{ id: "xss",       icon: "⚡", label: "XSS Tester",    color: "#ff9f0a", sub: "Reflejo/DOM"   },
{ id: "ssrf",      icon: "🔁", label: "SSRF / CORS",   color: "#ff6b35", sub: "Server-Side"   },
{ id: "jwt",       icon: "🔐", label: "JWT Analyzer",  color: "#bf5af2", sub: "Token Attack"  },
{ id: "hash",      icon: "🔓", label: "Hash Cracker",  color: "#0a84ff", sub: "Wordlist"      },
{ id: "encoder",   icon: "🔄", label: "Encoder",       color: "#32d74b", sub: "Encode/Decode" },
{ id: "repeater",  icon: "↩",  label: "HTTP Repeater", color: "#ffd60a", sub: "Request"       },
{ id: "apifuzz",   icon: "🕸",  label: "API Fuzzer",   color: "#ff2d55", sub: "Endpoints"     },
```

---

## 7. Orden de implementación

### Fase A — Target Board (base)
1. Expandir `WorkspaceContext.jsx` con ports, cves, creds, findings + acciones
2. Crear `TargetBoard.jsx` (drawer con 6 tabs, Send to logic)
3. Agregar toggle del board en el header de `OSShell.jsx`
4. Persistencia en localStorage

### Fase B — Conectar tools existentes
5. NetScope: `+ Board` en IPs, puertos, CVEs + `⬇ Import from Board` en input
6. VulnScanner: `+ Board` en CVEs y puertos
7. WebRecon: `+ Board` en subdominios y hallazgos
8. DirFuzzer: `+ Board` en URLs encontradas
9. SQLiTester: `+ Board` en inyecciones confirmadas
10. BruteForce: `+ Board` en credenciales válidas
11. MSFConsole: `+ Board` en sesiones abiertas

### Fase C — Nuevas tools (frontend + backend)
12. XSS Tester
13. SSRF / CORS Checker
14. JWT Analyzer
15. Hash Cracker
16. Encoder / Decoder (solo frontend)
17. HTTP Repeater
18. API Fuzzer

---

## Docker — cambios al Dockerfile y docker-compose

**Dockerfile `core`** — agregar dependencias:
```dockerfile
RUN apt-get install -y python3-passlib
RUN mkdir -p /opt/wordlists
COPY wordlists/api-endpoints.txt /opt/wordlists/api-endpoints.txt
```

**docker-compose.yml** — montar rockyou.txt como volume (pesa ~130MB, no va en build):
```yaml
core:
  volumes:
    - /ruta/local/rockyou.txt:/opt/wordlists/rockyou.txt:ro
```

**`wordlists/api-endpoints.txt`** — crear en el repo con ~500 paths comunes (`/api/v1/users`, `/admin`, `/swagger`, `/graphql`, etc.). Este archivo sí va en el repo (pequeño).

---

## Qué NO está en este spec

- DNS Recon tool (scope futuro)
- Social Intel / OSINT personas (scope futuro)
- Loot Manager dedicado (el Board cubre esto por ahora)
- Report Builder automático (scope futuro)
- Multi-target batch scanning (scope futuro)
