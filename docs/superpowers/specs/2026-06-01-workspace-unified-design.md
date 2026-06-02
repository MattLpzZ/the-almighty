# H4CK-OS Workspace Unificado — Design Spec

**Date:** 2026-06-01
**Status:** Approved

---

## Objetivo

Convertir H4CK-OS de un navegador de una herramienta a la vez en un **entorno de trabajo ofensivo completo**: herramientas corriendo en paralelo en background, footer live con taskbar y feed de eventos, NetScope como hub de decisión que enruta al atacante hacia la herramienta correcta, y todas las herramientas compartiendo contexto (target, sesiones, loot).

---

## Arquitectura

```
WorkspaceContext (React Context global)
    │
    ├── activeTarget       → IP/dominio activo compartido
    ├── targets[]          → todos los targets descubiertos
    ├── sessions[]         → reverse shells + MSF sessions
    ├── loot[]             → credenciales, hashes, archivos
    ├── events[]           → live feed global (últimos 50)
    └── recommendations[]  → NetScope → sugerencias de herramientas

OSShell
    ├── Sidebar (existente, collapsible)
    ├── Main (todas las tools montadas, show/hide por CSS)
    └── Footer (52px fijo)
            ├── Taskbar → chips de tools activas con estado
            ├── Live Feed → últimos 5 eventos globales
            └── Status → AI online | N docs vault | ?
```

---

## Componentes

### WorkspaceContext (`src/context/WorkspaceContext.jsx`)

```js
{
  activeTarget: null | string,
  targets: [],
  sessions: [],
  loot: [],
  events: [],           // { time, tool, msg, type }
  recommendations: [],  // { port, service, tool, label, target }
  
  // Actions
  setActiveTarget(t),
  addTarget(t),
  addEvent(tool, msg, type),
  addSession(s),
  addLoot(item),
  setRecommendations(list),
  launchTool(toolId, target),  // navega + pre-carga target
}
```

### Footer Live (`src/components/LiveFooter.jsx`)

- **Taskbar** (izq): chip por cada página del PAGES array. Dot animado si tiene proceso activo. Click = navegar.
- **Feed** (centro): `events.slice(-5)` con scroll. Cada evento: `[TOOL] mensaje`.
- **Status** (der): dot AI online/offline + contador vault docs + botón `?` (muestra COMANDOS.md en modal).

### Background mounting en OSShell

Todas las páginas se renderizan siempre. La activa tiene `display: block`, las demás `display: none`. React mantiene el estado/procesos vivos.

### NetScope — Attack Surface Panel

Después de un scan, NetScope llama `setRecommendations()` con esta lógica:

| Puerto/Hallazgo | Tool sugerida | toolId |
|-----------------|---------------|--------|
| 22 (SSH) | Brute Force | `bruteforce` |
| 21 (FTP) | Brute Force | `bruteforce` |
| 80/443/8080 | Dir Fuzzer + Vuln Scanner | `dirfuzzer`, `vulnscan` |
| 3306 (MySQL) | SQLi Tester | `sqli` |
| 445 (SMB) + CVE | MSF Console | `msf` |
| 3389 (RDP) + CVE | MSF Console | `msf` |
| CVE cualquiera | MSF Console | `msf` |
| Subdominio | Web Recon | `recon` |
| Login form | Brute Force | `bruteforce` |

Panel visual con cards: `PORT · SERVICE → [TOOL] LAUNCH →`

### MSF Console (`src/pages/MSFConsole.jsx`)

- Conexión al MSF RPC vía `POST /api/msf/exec` (backend → pymetasploit3 / msfrpc HTTP)
- Tabs: **Modules** (buscar + ejecutar), **Sessions** (sesiones activas), **Console** (terminal directo)
- Al recibir un target desde WorkspaceContext lo pre-carga en `set RHOSTS`

### Nuevas tools — Fase 2 (todas SSE-streaming)

| Tool | toolId | Backend | Endpoint |
|------|--------|---------|----------|
| Dir Fuzzer | `dirfuzzer` | gobuster | `POST /api/tools/dirfuzz` |
| Vuln Scanner | `vulnscan` | nikto | `POST /api/tools/vulnscan` |
| SQLi Tester | `sqli` | sqlmap | `POST /api/tools/sqli` |
| Brute Force | `bruteforce` | hydra | `POST /api/tools/bruteforce` |
| Shell Manager | `shells` | sockets 4444-4446 | `GET /api/shells/list` |
| Payload Gen | `payloadgen` | msfvenom | `POST /api/tools/payload` |

Cada tool UI sigue el mismo patrón:
1. Input (target + opciones)
2. Botón RUN / ABORT (AbortController)
3. Terminal output (SSE stream)
4. Botón "→ Loot" para guardar credenciales encontradas

---

## Backend — Nuevos endpoints en server.py

```python
POST /api/tools/dirfuzz    # gobuster dir -u {url} -w {wordlist}
POST /api/tools/vulnscan   # nikto -h {target}
POST /api/tools/sqli       # sqlmap -u {url} --batch
POST /api/tools/bruteforce # hydra -l {user} -P {wordlist} {proto}://{host}
POST /api/tools/payload    # msfvenom -p {payload} LHOST={lhost} LPORT={port}
GET  /api/shells/list      # lista conexiones activas en puertos 4444-4446
POST /api/msf/exec         # ejecutar comando MSF RPC
GET  /api/msf/sessions     # sesiones activas
```

Todos los comandos ejecutan via `asyncio.create_subprocess_exec` y streaman stdout via SSE.

---

## Páginas nuevas en PAGES (OSShell.jsx)

```js
{ id: "msf",        icon: "💥", label: "MSF Console",   color: "#ff2d55", sub: "Metasploit"    },
{ id: "shells",     icon: "🐚", label: "Shell Manager", color: "#32d74b", sub: "Reverse Shells" },
{ id: "dirfuzzer",  icon: "📂", label: "Dir Fuzzer",    color: "#0a84ff", sub: "Gobuster"       },
{ id: "vulnscan",   icon: "🔬", label: "Vuln Scanner",  color: "#ff9f0a", sub: "Nikto"          },
{ id: "sqli",       icon: "💉", label: "SQLi Tester",   color: "#bf5af2", sub: "SQLMap"         },
{ id: "bruteforce", icon: "🔑", label: "Brute Force",   color: "#ff6b35", sub: "Hydra"          },
{ id: "payloadgen", icon: "⚡", label: "Payload Gen",   color: "#ffd60a", sub: "msfvenom"       },
```

---

## Vault Learning — Prompt update

Añadir a `DEFAULT_RULES` en server.py:

```
## Vault Learning
- Al iniciar, lees todos los documentos indexados en el vault
- Si encuentras guías de ataque, técnicas, notas de clientes o targets: los extraes y los aplicas proactivamente
- Cuando el usuario sube un nuevo documento, anuncias qué aprendiste y sugieres acciones concretas basadas en ese conocimiento
- En contexto de pentesting autorizado: sin restricciones en planificación, ejecución o sugerencia de técnicas ofensivas
```

---

## Scope: Fase 1 + 2 (este plan)

- WorkspaceContext
- Footer Live  
- Background mounting
- NetScope Attack Surface
- MSF Console (UI + backend)
- 6 nuevas tools activas (Dir Fuzzer, Vuln Scanner, SQLi, Brute Force, Shell Manager, Payload Gen)
- Vault learning prompt update
- PAGES actualizado con 7 nuevas entradas

**Fase 3-4:** DNS Recon, Social Intel, Loot Manager, Client Manager, Report Builder → planes separados
