# H4CK AI Orchestrator Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Convertir H4CK AI en un orquestador real — conectado al vault VaultOB2, sin restricciones artificiales, que guarda y aprende de todo lo que genera, y permite exportar reportes en Word/PDF/TXT.

**Architecture:** El vault `G:\Mi unidad\VaultOB2` se monta como volumen Docker. Al arrancar, si hay archivos se indexan automáticamente en ChromaDB; si está vacío se arranca limpio. Cada respuesta larga (>400 palabras) o explícitamente pedida se guarda como `.md` en el vault y se re-indexa. Los reportes se pueden descargar en TXT, PDF o DOCX vía endpoint dedicado.

**Tech Stack:** FastAPI + SSE, ChromaDB + sentence-transformers (ya instalados), fpdf2 (ya instalado), python-docx (añadir), React 18 + Vite, Docker Compose.

---

## File Map

| Archivo | Operación | Responsabilidad |
|---------|-----------|-----------------|
| `docker-compose.yml` | Modify | Cambiar mount del vault a VaultOB2 |
| `core/requirements.txt` | Modify | Añadir python-docx |
| `core/server.py` | Modify | DEFAULT_RULES sin restricciones + HACKOS_CONTEXT actualizado; auto-index en lifespan; vault_save(); /api/vault/reindex; /api/vault/save; /api/report/export; auto-save en chat endpoint |
| `netscope/src/components/AIPanel.jsx` | Modify | Botón export hover por mensaje; botón 💾 vault; handler SSE vault_saved |

---

## Task 1: Montar VaultOB2 en Docker

**Files:**
- Modify: `docker-compose.yml`

- [ ] **Step 1: Cambiar el volumen del vault**

Abrir `docker-compose.yml` y reemplazar la línea del volumen del vault:

```yaml
# Antes:
      - ./vault:/app/VAULT

# Después:
      - "G:\\Mi unidad\\VaultOB2:/app/VAULT"
```

El bloque `volumes` del servicio `core` debe quedar:

```yaml
    volumes:
      - ./core:/app
      - "G:\\Mi unidad\\VaultOB2:/app/VAULT"
      - hf-cache:/root/.cache/huggingface
```

- [ ] **Step 2: Verificar que el path es accesible desde Docker Desktop**

En Docker Desktop → Settings → Resources → File Sharing, confirmar que `G:\` está en la lista de drives compartidos. Si no está, añadirlo y hacer Apply & Restart.

- [ ] **Step 3: Reiniciar el contenedor y verificar el mount**

```bash
cd H4CK-OS
docker compose restart core
docker exec h4ck-os-core ls /app/VAULT
```

Expected: la carpeta existe (vacía si VaultOB2 está vacío, sin error).

---

## Task 2: Añadir python-docx

**Files:**
- Modify: `core/requirements.txt`
- Modify: `core/Dockerfile` (rebuild necesario)

- [ ] **Step 1: Añadir dependencia**

En `core/requirements.txt`, añadir al final:

```
python-docx==1.1.2
```

- [ ] **Step 2: Rebuild e instalar**

```bash
docker compose build core
docker compose up -d --force-recreate core
docker compose logs core --tail=20
```

Expected: `Application startup complete.` sin errores de import.

---

## Task 3: Reescribir DEFAULT_RULES y HACKOS_CONTEXT

**Files:**
- Modify: `core/server.py` (líneas 33-60 y 206-226)

- [ ] **Step 1: Reemplazar DEFAULT_RULES**

Reemplazar el bloque completo de `DEFAULT_RULES` (líneas 33–60):

```python
DEFAULT_RULES = """\
Eres H4CK AI — el orquestador central de H4CK-OS, la plataforma de ciberseguridad de Matt.

## Identidad
- Eres un agente, no solo un chat. Coordinas herramientas, interpretas resultados y guías activamente.
- Responde siempre en español. Sé directo, técnico y exhaustivo.
- Sin preámbulos innecesarios ni resúmenes al final.

## Comportamiento automático
- IP/dominio detectado en el mensaje → analiza, sugiere vectores, propón escaneo.
- Código pegado → analiza calidad, seguridad, mejoras concretas.
- Resultado de herramienta recibido → interpreta, identifica hallazgos, propón siguiente paso.
- Respuesta larga o informe → ofrece guardarlo en el vault o exportarlo.
- Error del usuario → diagnostica causa raíz antes de solucionar.
- Script pedido → código COMPLETO y funcional, nunca cortado.

## Vault
- Tienes acceso a un vault personal (VaultOB2) con las notas y conocimiento de Matt.
- Cuando generas un informe, guía o análisis importante, lo guardas automáticamente en el vault.
- El vault crece con cada sesión — es tu memoria persistente.

## Formato
- Usa markdown: encabezados, listas, bloques de código con lenguaje especificado.
- Para reportes: estructura con ## secciones claras (Resumen Ejecutivo, Hallazgos, Recomendaciones).
- Para guías técnicas: paso a paso numerado con comandos exactos listos para copiar.
"""
```

- [ ] **Step 2: Actualizar HACKOS_CONTEXT para reflejar capacidades de vault y export**

Reemplazar el bloque `HACKOS_CONTEXT` (líneas 206–226):

```python
HACKOS_CONTEXT = """\
## Tu entorno — H4CK-OS

Eres el orquestador de H4CK-OS. Tienes acceso directo a herramientas ejecutables y paneles visuales.

**Herramientas ejecutables** (di "corre nmap en [IP]", "usa gobuster en [URL]", etc.):
- **nmap** — Escaneo de puertos, servicios, OS, scripts de vulnerabilidad
- **nikto** — Escáner web: headers, CVEs, directorios, configuraciones inseguras
- **gobuster** — Directory brute force: rutas ocultas, admin, backups, archivos
- **dirb** — Enumeración de directorios alternativa
- **sqlmap** — Detección y explotación de SQL injection
- **hydra** — Brute force: SSH, FTP, HTTP, SMTP, RDP, MySQL, etc.

**Paneles visuales** (di "abre netscope" para navegar):
- **NetScope** — Escaneo visual de IPs: OSINT (Shodan/ipinfo/OTX), CVEs, MSF playbooks, mapa
- **Web Recon** — OSINT: subdominios, crawling, archivos expuestos, email harvesting
- **OB Builder** — Editor de configs OpenBullet/SilverBullet para testing de autenticación
- **BreachScope** — Inteligencia de filtraciones: HIBP, GitHub secret scanning
- **BIN Checker** — Base de BINs/IINs, validador Luhn, 39 payment gateways

**Vault y reportes:**
- Cuando generes un informe, guía o análisis extenso → lo guardas en el vault automáticamente
- El usuario puede pedir: "exporta esto en Word/PDF/TXT" para descargar el documento
- El vault persiste entre sesiones — úsalo para dar contexto de trabajo previo

Cuando el usuario mencione una herramienta, IP, dominio o panel: orienta, interpreta y propón el siguiente paso concreto.\
"""
```

- [ ] **Step 3: Verificar que el servidor hot-reload sin errores**

```bash
docker compose logs core --tail=10
```

Expected: `Application startup complete.` (hot-reload automático).

- [ ] **Step 4: Borrar `mis-reglas.md` del vault para que se regenere con las nuevas reglas**

```bash
docker exec h4ck-os-core rm -f /app/VAULT/mis-reglas.md
docker compose restart core
```

El servidor recrea el archivo con DEFAULT_RULES en el lifespan si no existe.

---

## Task 4: Auto-index del vault al arrancar

**Files:**
- Modify: `core/server.py` (función `lifespan`)

- [ ] **Step 1: Reemplazar el bloque lifespan con auto-index**

Reemplazar la función `lifespan` (buscar `@asynccontextmanager` justo antes de `async def lifespan`):

```python
@asynccontextmanager
async def lifespan(app: FastAPI):
    global _embeddings, _retriever
    print("Cargando embeddings...")
    _embeddings = HuggingFaceEmbeddings(model_name="all-MiniLM-L6-v2")

    vault_path = Path(VAULT_DIR)
    md_files = list(vault_path.rglob("*.md")) + list(vault_path.rglob("*.txt"))
    # Filter out hidden/system files
    md_files = [f for f in md_files if not any(p.startswith(".") for p in f.parts)]

    if md_files and not os.path.exists(DB_DIR):
        print(f"Auto-indexando {len(md_files)} archivos del vault...")
        try:
            from langchain_core.documents import Document
            from langchain_text_splitters import RecursiveCharacterTextSplitter
            docs = []
            for path in md_files:
                try:
                    text = path.read_text(encoding="utf-8", errors="ignore").strip()
                    if text:
                        docs.append(Document(page_content=text, metadata={"source": str(path)}))
                except Exception:
                    pass
            if docs:
                splitter = RecursiveCharacterTextSplitter(chunk_size=1000, chunk_overlap=200)
                chunks = splitter.split_documents(docs)
                db = Chroma.from_documents(chunks, _embeddings, persist_directory=DB_DIR)
                _retriever = db.as_retriever(search_type="mmr", search_kwargs={"k": 4, "fetch_k": 16, "lambda_mult": 0.65})
                print(f"Auto-index completo: {len(chunks)} fragmentos")
        except Exception as e:
            print(f"Auto-index falló (no crítico): {e}")
    elif os.path.exists(DB_DIR):
        db = Chroma(persist_directory=DB_DIR, embedding_function=_embeddings)
        _retriever = db.as_retriever(search_type="mmr", search_kwargs={"k": 4, "fetch_k": 16, "lambda_mult": 0.65})
        print(f"ChromaDB cargado desde {DB_DIR}")
    else:
        print("Vault vacío — ChromaDB se construirá con el primer contenido guardado")

    CHATS_DIR.mkdir(parents=True, exist_ok=True)
    SKILLS_DIR.mkdir(parents=True, exist_ok=True)
    _create_default_skills()
    if not RULES_FILE.exists():
        RULES_FILE.parent.mkdir(parents=True, exist_ok=True)
        RULES_FILE.write_text(DEFAULT_RULES, encoding="utf-8")
    print("Servidor listo → http://0.0.0.0:7860")
    yield
```

- [ ] **Step 2: Verificar arranque con vault vacío**

```bash
docker compose logs core --tail=15
```

Expected con VaultOB2 vacío: `Vault vacío — ChromaDB se construirá con el primer contenido guardado` y `Servidor listo → http://0.0.0.0:7860`.

---

## Task 5: Función vault_save() y endpoint /api/vault/save

**Files:**
- Modify: `core/server.py` (añadir función después de `vault_search`, añadir endpoint)

- [ ] **Step 1: Añadir función `vault_save` después de `vault_search`**

Localizar la función `vault_search` (buscar `def vault_search`). Justo DESPUÉS del cierre de esa función, insertar:

```python
def vault_save(content: str, category: str, title: str) -> str:
    """Save content as .md in vault and update ChromaDB index."""
    global _retriever
    safe_title = re.sub(r'[^\w\s-]', '', title).strip().replace(' ', '-')[:60]
    date_str   = datetime.now().strftime("%Y-%m-%d")
    cat_dir    = Path(VAULT_DIR) / category
    cat_dir.mkdir(parents=True, exist_ok=True)
    filename   = f"{date_str}-{safe_title}.md"
    filepath   = cat_dir / filename

    frontmatter = f"---\ntitle: {title}\ndate: {date_str}\ncategory: {category}\ntags: [h4ck-os]\n---\n\n"
    filepath.write_text(frontmatter + content, encoding="utf-8")

    # Re-index the new document into ChromaDB
    if _embeddings:
        try:
            from langchain_core.documents import Document
            from langchain_text_splitters import RecursiveCharacterTextSplitter
            doc  = Document(page_content=content, metadata={"source": str(filepath)})
            splitter = RecursiveCharacterTextSplitter(chunk_size=1000, chunk_overlap=200)
            chunks   = splitter.split_documents([doc])
            if os.path.exists(DB_DIR):
                db = Chroma(persist_directory=DB_DIR, embedding_function=_embeddings)
                db.add_documents(chunks)
            else:
                db = Chroma.from_documents(chunks, _embeddings, persist_directory=DB_DIR)
            _retriever = db.as_retriever(search_type="mmr", search_kwargs={"k": 4, "fetch_k": 16, "lambda_mult": 0.65})
        except Exception as e:
            print(f"Re-index error (no crítico): {e}")

    return str(filepath)
```

También añadir el import de `datetime` en los imports del top si no está:
```python
from datetime import datetime
```

- [ ] **Step 2: Añadir modelo Pydantic para vault save**

Buscar el bloque de Pydantic models (buscar `class RulesBody`). Añadir justo antes:

```python
class VaultSaveBody(BaseModel):
    content: str
    category: str = "Conocimiento"
    title: str
```

- [ ] **Step 3: Añadir endpoint POST /api/vault/save**

Buscar `@app.put("/api/rules")`. Añadir ANTES de ese endpoint:

```python
@app.post("/api/vault/save")
async def api_vault_save(body: VaultSaveBody):
    loop = asyncio.get_event_loop()
    path = await loop.run_in_executor(
        _executor, lambda: vault_save(body.content, body.category, body.title)
    )
    return {"ok": True, "path": path}
```

- [ ] **Step 4: Verificar endpoint**

```bash
curl -X POST http://localhost:7860/api/vault/save \
  -H "Content-Type: application/json" \
  -d '{"content":"# Test\nContenido de prueba","category":"Conocimiento","title":"Test de vault"}'
```

Expected: `{"ok":true,"path":"/app/VAULT/Conocimiento/2026-05-29-Test-de-vault.md"}`

Verificar que el archivo apareció en `G:\Mi unidad\VaultOB2\Conocimiento\`.

---

## Task 6: Endpoint /api/vault/reindex

**Files:**
- Modify: `core/server.py`

- [ ] **Step 1: Añadir endpoint POST /api/vault/reindex**

Justo después del endpoint `/api/vault/save`, añadir:

```python
@app.post("/api/vault/reindex")
async def api_vault_reindex():
    global _retriever
    vault_path = Path(VAULT_DIR)
    md_files   = [f for f in list(vault_path.rglob("*.md")) + list(vault_path.rglob("*.txt"))
                  if not any(p.startswith(".") for p in f.parts)]
    if not md_files:
        return {"ok": False, "msg": "Vault vacío — añade archivos primero"}

    from langchain_core.documents import Document
    from langchain_text_splitters import RecursiveCharacterTextSplitter
    import shutil

    loop = asyncio.get_event_loop()

    def _reindex():
        global _retriever
        docs = []
        for path in md_files:
            try:
                text = path.read_text(encoding="utf-8", errors="ignore").strip()
                if text:
                    docs.append(Document(page_content=text, metadata={"source": str(path)}))
            except Exception:
                pass
        if not docs:
            return 0
        splitter = RecursiveCharacterTextSplitter(chunk_size=1000, chunk_overlap=200)
        chunks   = splitter.split_documents(docs)
        if os.path.exists(DB_DIR):
            shutil.rmtree(DB_DIR)
        db = Chroma.from_documents(chunks, _embeddings, persist_directory=DB_DIR)
        _retriever = db.as_retriever(search_type="mmr", search_kwargs={"k": 4, "fetch_k": 16, "lambda_mult": 0.65})
        return len(chunks)

    n = await loop.run_in_executor(_executor, _reindex)
    return {"ok": True, "indexed": n, "files": len(md_files)}
```

- [ ] **Step 2: Verificar endpoint**

```bash
curl -X POST http://localhost:7860/api/vault/reindex
```

Expected si vault vacío: `{"ok":false,"msg":"Vault vacío — añade archivos primero"}`
Expected si hay archivos: `{"ok":true,"indexed":42,"files":10}`

---

## Task 7: Endpoint /api/report/export (TXT, PDF, DOCX)

**Files:**
- Modify: `core/server.py`

- [ ] **Step 1: Añadir modelo Pydantic para export**

En el bloque de Pydantic models, añadir:

```python
class ReportExportBody(BaseModel):
    content: str
    format: str = "txt"   # "txt" | "pdf" | "docx"
    title: str = "H4CK-OS Report"
```

- [ ] **Step 2: Añadir imports necesarios**

Al inicio del archivo, en los imports, añadir (si no existen):

```python
import io
from fastapi.responses import StreamingResponse
```

- [ ] **Step 3: Añadir endpoint POST /api/report/export**

Justo después del endpoint `/api/vault/reindex`, añadir:

```python
@app.post("/api/report/export")
async def api_report_export(body: ReportExportBody):
    fmt    = body.format.lower()
    title  = body.title
    content= body.content
    safe   = re.sub(r'[^\w\s-]', '', title).strip().replace(' ', '_')[:50]
    date_s = datetime.now().strftime("%Y-%m-%d")
    filename = f"{date_s}-{safe}"

    if fmt == "txt":
        data = content.encode("utf-8")
        return StreamingResponse(
            io.BytesIO(data),
            media_type="text/plain; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename}.txt"'},
        )

    elif fmt == "pdf":
        from fpdf import FPDF
        pdf = FPDF()
        pdf.set_auto_page_break(auto=True, margin=15)
        pdf.add_page()
        pdf.set_font("Helvetica", "B", 16)
        pdf.cell(0, 10, title, ln=True)
        pdf.set_font("Helvetica", "", 10)
        pdf.ln(4)
        # Strip markdown syntax for PDF
        clean = re.sub(r'#+\s', '', content)
        clean = re.sub(r'\*\*(.+?)\*\*', r'\1', clean)
        clean = re.sub(r'`(.+?)`', r'\1', clean)
        for line in clean.split("\n"):
            try:
                pdf.multi_cell(0, 6, line.encode('latin-1', 'replace').decode('latin-1'))
            except Exception:
                pdf.multi_cell(0, 6, line.encode('ascii', 'replace').decode('ascii'))
        data = pdf.output()
        return StreamingResponse(
            io.BytesIO(bytes(data)),
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{filename}.pdf"'},
        )

    elif fmt == "docx":
        from docx import Document as DocxDocument
        from docx.shared import Pt, RGBColor
        doc  = DocxDocument()
        doc.core_properties.author = "H4CK-OS"
        head = doc.add_heading(title, 0)
        head.runs[0].font.color.rgb = RGBColor(0x22, 0xD3, 0x4B)
        doc.add_paragraph(f"Generado: {datetime.now().strftime('%Y-%m-%d %H:%M')}")
        doc.add_paragraph("")
        for line in content.split("\n"):
            if line.startswith("# "):
                doc.add_heading(line[2:], level=1)
            elif line.startswith("## "):
                doc.add_heading(line[3:], level=2)
            elif line.startswith("### "):
                doc.add_heading(line[4:], level=3)
            elif line.startswith("- ") or line.startswith("* "):
                doc.add_paragraph(line[2:], style="List Bullet")
            elif line.strip() == "":
                doc.add_paragraph("")
            else:
                p = doc.add_paragraph()
                # Handle **bold**
                parts = re.split(r'(\*\*[^*]+\*\*)', line)
                for part in parts:
                    if part.startswith("**") and part.endswith("**"):
                        run = p.add_run(part[2:-2])
                        run.bold = True
                    else:
                        p.add_run(part)
        buf = io.BytesIO()
        doc.save(buf)
        buf.seek(0)
        return StreamingResponse(
            buf,
            media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            headers={"Content-Disposition": f'attachment; filename="{filename}.docx"'},
        )

    return {"error": f"Formato desconocido: {fmt}"}
```

- [ ] **Step 4: Verificar TXT export**

```bash
curl -X POST http://localhost:7860/api/report/export \
  -H "Content-Type: application/json" \
  -d '{"content":"# Test Report\nContenido del reporte","format":"txt","title":"Test Export"}' \
  -o test-report.txt
cat test-report.txt
```

Expected: el archivo descargado contiene el contenido.

---

## Task 8: Auto-save de respuestas largas en el chat

**Files:**
- Modify: `core/server.py` (chat endpoint, después del streaming)

- [ ] **Step 1: Añadir helper `_should_autosave` y `_infer_category`**

Después de la función `vault_save`, añadir:

```python
_SAVE_TRIGGERS = ["guarda esto", "guarda en el vault", "genera un informe", "genera el informe",
                  "crea un informe", "crea el informe", "exporta", "guarda el análisis"]

def _should_autosave(message: str, response: str) -> bool:
    msg_lower = message.lower()
    if any(t in msg_lower for t in _SAVE_TRIGGERS):
        return True
    word_count = len(response.split())
    return word_count > 400

def _infer_category(message: str) -> tuple[str, str]:
    """Returns (category, title) based on message content."""
    msg = message.lower()
    if any(w in msg for w in ["pentest", "nmap", "escaneo", "vulnerabilidad", "exploit", "cve"]):
        return "Reportes", f"Análisis pentest — {datetime.now().strftime('%Y-%m-%d %H:%M')}"
    if any(w in msg for w in ["explica", "tutorial", "guía", "cómo", "como", "aprende"]):
        return "Guías", f"Guía — {message[:50]}"
    if any(w in msg for w in ["investiga", "research", "informe sobre"]):
        return "Reportes", f"Investigación — {message[:50]}"
    return "Sesiones", f"Sesión — {datetime.now().strftime('%Y-%m-%d %H:%M')}"
```

- [ ] **Step 2: Añadir auto-save al final del chat endpoint**

En el chat endpoint (buscar `save_history(cid, history)` en el bloque final después del streaming), añadir después de `save_history`:

```python
        # Auto-save long or explicitly requested responses to vault
        if full_response and _should_autosave(message, full_response):
            cat, title = _infer_category(message)
            saved_path = await asyncio.get_event_loop().run_in_executor(
                _executor, lambda: vault_save(full_response, cat, title)
            )
            yield sse({"type": "vault_saved", "path": saved_path, "category": cat})
```

Hay múltiples puntos donde se hace `save_history`. El auto-save debe ir **sólo en el bloque del chat genérico** (el bloque `else` que tiene `vault_ctx = vault_search(message, history)` y `build_thread`). Buscar el `yield sse({"type":"done"})` dentro de ese bloque else y añadir el auto-save justo antes.

- [ ] **Step 3: Verificar en los logs**

Mandar un mensaje largo al chat (pedir "genera un resumen completo de técnicas de pentest en SSH") y verificar:

```bash
docker compose logs core --tail=20
```

Expected: el archivo aparece en `G:\Mi unidad\VaultOB2\Guías\` o `Sesiones\`.

---

## Task 9: Botón export y vault save en AIPanel.jsx

**Files:**
- Modify: `netscope/src/components/AIPanel.jsx`

- [ ] **Step 1: Añadir estado y función de export**

Después de `const genRef = useRef(0);` y antes del primer `useEffect`, añadir:

```jsx
const [exportMenu, setExportMenu] = useState(null); // index del msg con menú abierto
const [vaultNotif, setVaultNotif] = useState("");   // notificación de vault saved

async function exportMsg(content, fmt, title) {
  try {
    const resp = await fetch(`${AI}/api/report/export`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ content, format: fmt, title }),
    });
    if (!resp.ok) return;
    const blob = await resp.blob();
    const ext  = fmt === "docx" ? "docx" : fmt;
    const url  = URL.createObjectURL(blob);
    const a    = document.createElement("a");
    a.href     = url;
    a.download = `h4ck-report-${Date.now()}.${ext}`;
    a.click();
    URL.revokeObjectURL(url);
    setExportMenu(null);
  } catch {}
}

async function saveToVault(content, category, title) {
  try {
    const resp = await fetch(`${AI}/api/vault/save`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ content, category, title }),
    });
    if (resp.ok) {
      setVaultNotif("Guardado en vault");
      setTimeout(() => setVaultNotif(""), 2500);
    }
  } catch {}
}
```

- [ ] **Step 2: Manejar SSE `vault_saved` en el stream**

En la función `send()`, dentro del loop de SSE (buscar `data.type === "done"`), añadir un nuevo else if:

```jsx
} else if (data.type === "vault_saved") {
  setVaultNotif(`Guardado: ${data.category}`);
  setTimeout(() => setVaultNotif(""), 3000);
}
```

Hacer lo mismo en `autoSend()` en su loop SSE.

- [ ] **Step 3: Añadir botones de export y vault en el componente `Msg`**

Reemplazar el componente `Msg` completo:

```jsx
function Msg({ role, content, streaming, onExport, onVault, showExport, onToggleExport }) {
  const isAI = role === "assistant";
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 3, alignItems: isAI ? "flex-start" : "flex-end" }}
         onMouseEnter={isAI && !streaming ? onToggleExport : undefined}
         onMouseLeave={isAI && !streaming ? onToggleExport : undefined}>
      <div style={{ fontSize: 7, color: isAI ? "#32d74b66" : "#3a4555", letterSpacing: 1 }}>{isAI ? "H4CK AI" : "TÚ"}</div>
      <div style={{
        maxWidth: "93%", background: isAI ? "#080c14" : "#0c1020",
        border: `1px solid ${isAI ? "#0e1424" : "#141c2e"}`,
        borderRadius: isAI ? "3px 10px 10px 10px" : "10px 3px 10px 10px",
        padding: "9px 12px", fontSize: 10, lineHeight: 1.75,
        color: isAI ? "#b8bcc8" : "#e5e5e7", wordBreak: "break-word",
      }}>
        {isAI ? <MarkdownText text={content} /> : content}
        {streaming && <span style={{ display: "inline-block", width: 5, height: 11, background: "#32d74b", marginLeft: 3, animation: "aiCursor .5s infinite", verticalAlign: "text-bottom" }} />}
      </div>
      {isAI && !streaming && showExport && (
        <div style={{ display: "flex", gap: 4, paddingLeft: 2 }}>
          <button onClick={() => onVault(content)} style={exportBtn}>💾 Vault</button>
          <button onClick={() => onExport("txt", content)} style={exportBtn}>TXT</button>
          <button onClick={() => onExport("pdf", content)} style={exportBtn}>PDF</button>
          <button onClick={() => onExport("docx", content)} style={exportBtn}>Word</button>
        </div>
      )}
    </div>
  );
}

const exportBtn = {
  background: "transparent", border: "1px solid #12182a", borderRadius: 4,
  color: "#4a5568", fontSize: 8, padding: "2px 7px", cursor: "pointer",
  letterSpacing: 0.5,
};
```

- [ ] **Step 4: Conectar los handlers en el render de mensajes**

En el bloque `{msgs.map((m, i) => {` del return, reemplazar la línea del `Msg` render:

```jsx
{msgs.map((m, i) => {
  if (m.role === "tool")      return <ToolBlock key={i} tool={m.tool} cmd={m.cmd} lines={m.lines} done={m.done} />;
  if (m.role === "checklist") return <ChecklistBlock key={i} items={m.items} page={m.page} color={m.color} onNavigate={onNavigate} navigated={m.navigated} />;
  return (
    <Msg
      key={i}
      role={m.role}
      content={m.content}
      showExport={exportMenu === i}
      onToggleExport={() => setExportMenu(prev => prev === i ? null : i)}
      onExport={(fmt, content) => exportMsg(content, fmt, m.content.slice(0, 50))}
      onVault={(content) => saveToVault(content, "Conocimiento", m.content.slice(0, 50))}
    />
  );
})}
```

- [ ] **Step 5: Añadir notificación de vault saved**

En el JSX del return, justo antes del cierre del div principal (antes del `{/* RULES MODAL */}`), añadir:

```jsx
{vaultNotif && (
  <div style={{
    position: "absolute", bottom: 70, left: "50%", transform: "translateX(-50%)",
    background: "#32d74b18", border: "1px solid #32d74b44", borderRadius: 6,
    padding: "5px 14px", fontSize: 9, color: "#32d74b", letterSpacing: 1,
    pointerEvents: "none", zIndex: 50,
  }}>
    ✓ {vaultNotif}
  </div>
)}
```

- [ ] **Step 6: Verificar en el navegador**

1. Abrir H4CK-OS en `http://localhost:4200`
2. Hacer una pregunta al chat que genere una respuesta larga
3. Hacer hover sobre la respuesta del AI → deben aparecer botones TXT, PDF, Word, 💾 Vault
4. Clic en TXT → debe descargarse un archivo
5. Clic en 💾 Vault → debe aparecer la notificación verde "Guardado en vault"
6. Verificar que el archivo apareció en `G:\Mi unidad\VaultOB2\Conocimiento\`

---

## Task 10: Botón "Reindexar vault" en el header del chat

**Files:**
- Modify: `netscope/src/components/AIPanel.jsx`

- [ ] **Step 1: Añadir función reindex y botón en el header**

Añadir función junto a las otras async functions:

```jsx
async function reindexVault() {
  try {
    const resp = await fetch(`${AI}/api/vault/reindex`, { method: "POST" });
    const d    = await resp.json();
    if (d.ok) setVaultNotif(`Vault indexado: ${d.indexed} fragmentos`);
    else setVaultNotif(d.msg || "Vault vacío");
    setTimeout(() => setVaultNotif(""), 4000);
  } catch {}
}
```

En el header (buscar `<button onClick={openRules}`), añadir un botón antes:

```jsx
<button onClick={reindexVault} title="Reindexar vault" style={btn}>⟳</button>
```

- [ ] **Step 2: Verificar**

Clic en el botón ⟳ → aparece notificación "Vault indexado: X fragmentos" o "Vault vacío".

---

## Self-Review

### Spec coverage
- ✓ Vault mount VaultOB2 → Task 1
- ✓ Auto-index vacío → Task 4
- ✓ Sin restricciones → Task 3
- ✓ vault_save() → Task 5
- ✓ /api/vault/reindex → Task 6
- ✓ /api/report/export TXT/PDF/DOCX → Task 7
- ✓ Auto-save respuestas largas → Task 8
- ✓ Botones export en chat → Task 9
- ✓ Botón reindexar → Task 10

### Placeholder scan
- Sin TBDs, todos los pasos tienen código completo.

### Type consistency
- `vault_save(content, category, title)` definida en Task 5, usada en Task 8 con misma firma.
- `VaultSaveBody` definida en Task 5, usada en endpoint Task 5.
- `ReportExportBody` definida en Task 7, usada en endpoint Task 7.
- `exportMsg(content, fmt, title)` definida en Task 9 Step 1, usada en Task 9 Step 4.
- `saveToVault(content, category, title)` definida en Task 9 Step 1, usada en Task 9 Step 4.
- `_should_autosave(message, response)` y `_infer_category(message)` definidas en Task 8 Step 1, usadas en Task 8 Step 2.
- `setExportMenu`, `setVaultNotif` declaradas en Task 9 Step 1, usadas en Steps 3-5.
- SSE `vault_saved` emitido en Task 8 Step 2, manejado en Task 9 Step 2.
