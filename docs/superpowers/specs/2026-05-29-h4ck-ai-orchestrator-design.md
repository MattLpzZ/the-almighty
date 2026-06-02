# H4CK AI — Orquestador con Vault Design

**Date:** 2026-05-29
**Project:** H4CK-OS / core (server.py) + netscope (AIPanel.jsx)

---

## Objetivo

Convertir H4CK AI de un chat asistido en un **orquestador real**: coordina todas las tools de H4CK-OS, aprende de lo que genera, y acumula conocimiento en el vault de Obsidian del usuario (`G:\Mi unidad\VaultOB2`). Sin restricciones en el prompt — la IA evoluciona con la plataforma.

---

## Arquitectura

```
VaultOB2 (Google Drive, Windows host)
    │
    ▼ montado como volumen Docker
/app/VAULT  (contenedor core)
    │
    ├── auto-indexado → ChromaDB (al arrancar y cuando cambia)
    └── escritura → IA guarda reportes/guías/sesiones aquí
    
Usuario → AIPanel → server.py chat endpoint
                        │
                        ├── vault_search()  → ChromaDB → contexto relevante
                        ├── tools (nmap, NetScope, gobuster…)
                        └── auto-save → /app/VAULT/Reportes|Guías|Sesiones
```

---

## Componentes

### 1. Vault mount (docker-compose.yml)
- Cambiar volumen de `./vault:/app/VAULT` a `G:\Mi unidad\VaultOB2:/app/VAULT`
- El vault empieza vacío — el servidor arranca limpio y se llena con el uso

### 2. Auto-index al arrancar (server.py lifespan)
- Si `VAULT_DIR` tiene archivos `.md`/`.txt` → indexar a ChromaDB
- Si está vacío → arrancar con `_retriever = None`, no fallar
- Exponer endpoint `POST /api/vault/reindex` para reindexar on-demand desde el chat

### 3. Prompt sin restricciones (DEFAULT_RULES)
- Eliminar todos los disclaimers de "entorno autorizado"
- Prompt centrado en: personalidad, capacidades, formato, idioma
- Agregar sección explícita: qué tools tiene disponibles y cómo activarlas
- Agregar: "Guarda automáticamente en el vault lo que generes"

### 4. Auto-save al vault (server.py)
Función `vault_save(content, category, title)`:
- `category`: `Reportes` | `Guías` | `Sesiones` | `Conocimiento`
- Genera un `.md` con frontmatter (fecha, tags, fuente)
- Lo guarda en `/app/VAULT/{category}/{YYYY-MM-DD}-{title}.md`
- Después del guardado: re-indexa ese documento en ChromaDB
- Emite SSE `{"type": "vault_saved", "path": "...", "category": "..."}` al frontend

Cuándo guardar automáticamente:
- Cuando la respuesta supera ~500 palabras (probablemente es un informe o guía)
- Cuando el usuario pide explícitamente "guarda esto", "genera un informe"
- Al final de cada sesión de pentest (resumen automático)

### 5. Export de reportes (server.py)
Endpoint `POST /api/report/export`:
- Body: `{ content, format, title }` — format: `"docx"` | `"pdf"` | `"txt"`
- **TXT**: devuelve texto plano, `Content-Disposition: attachment`
- **PDF**: usa `fpdf2` (ya instalado) para generar PDF estructurado
- **DOCX**: usa `python-docx` (añadir a requirements.txt) para Word
- Devuelve el archivo como download stream

### 6. Botón export en AIPanel.jsx
- Cada mensaje del assistant tiene un botón hover "⬇" que abre un mini-menú: TXT / PDF / Word
- El botón llama a `/api/report/export` y dispara `window.URL.createObjectURL` para descarga
- También botón "💾 Vault" que llama a `/api/vault/save` explícitamente

---

## Estructura del vault generada por la IA

```
VaultOB2/
├── Reportes/
│   └── 2026-05-29-pentest-64.57.142.147.md
├── Guías/
│   └── 2026-05-29-eternalblue-explotacion.md
├── Sesiones/
│   └── 2026-05-29-sesion-h4ckos.md
└── Conocimiento/
    └── (notas que agregue el usuario manualmente)
```

---

## Cambios por archivo

| Archivo | Cambio |
|---------|--------|
| `docker-compose.yml` | Cambiar mount de vault, añadir variable VAULT_DIR |
| `core/requirements.txt` | Añadir `python-docx` |
| `core/server.py` | `DEFAULT_RULES` sin restricciones + capacidades claras; `vault_save()`; `/api/vault/reindex`; `/api/report/export`; auto-save en chat endpoint |
| `netscope/src/components/AIPanel.jsx` | Botón export por mensaje; botón "💾 Vault"; SSE handler para `vault_saved` |

---

## Fuera de scope (v1)

- Watcher automático de cambios en vault (file system watch)
- UI de navegación del vault dentro de H4CK-OS
- Sincronización bidireccional con Obsidian en tiempo real
