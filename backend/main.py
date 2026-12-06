"""
The Almighty — Backend API
Server-side OSINT aggregation. Wraps public free APIs server-side so the
frontend escapes CORS limits and gains SQLite findings persistence.

Endpoints consumed by the frontend (osint.js):
  GET  /ip/{ip}             → aggregate Shodan + ipinfo + OTX
  GET  /dns/{domain}        → DNS via Cloudflare DoH
  GET  /subdomains/{domain} → crt.sh + HackerTarget + OTX passive DNS
  GET  /headers?url=        → HTTP headers + security score
  GET  /health              → liveness probe

Extra endpoints (findings persistence):
  GET    /findings
  POST   /findings
  DELETE /findings/{id}
"""

import asyncio
import json
import os
import re
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Optional

import httpx
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware

# ── App ───────────────────────────────────────────────────────────────────────
app = FastAPI(
    title="The Almighty API",
    description="Server-side OSINT & vulnerability intelligence",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
)

ALLOWED_ORIGINS = [o.strip() for o in os.getenv("ALLOWED_ORIGINS", "*").split(",")]

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)

# ── SQLite ────────────────────────────────────────────────────────────────────
DB_PATH = Path(os.getenv("DB_PATH", "data/findings.db"))

def _db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def _init_db():
    with _db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS findings (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                target     TEXT    NOT NULL,
                finding    TEXT    NOT NULL,
                severity   TEXT    NOT NULL,
                source     TEXT,
                ts         TEXT    NOT NULL,
                session_id TEXT,
                raw        TEXT
            )
        """)
        conn.commit()

_init_db()

# ── HTTP helpers ──────────────────────────────────────────────────────────────
UA = "Mozilla/5.0 (compatible; the-almighty/1.0; +https://github.com/MattLpzZ/the-almighty)"
BASE_HDRS = {"User-Agent": UA, "Accept": "application/json"}

async def _get(client: httpx.AsyncClient, url: str, timeout: float = 12.0, headers: dict = None):
    try:
        h = {**BASE_HDRS, **(headers or {})}
        r = await client.get(url, timeout=timeout, headers=h, follow_redirects=True)
        return r
    except Exception:
        return None

def _safe_json(r):
    if not r:
        return {}
    try:
        return r.json()
    except Exception:
        return {}

# ── Validators ────────────────────────────────────────────────────────────────
_IP_RE     = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
_DOMAIN_RE = re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z]{2,})+$")
_PRIVATE   = re.compile(r"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|0\.0\.0\.0|::1$)")

def _validate_ip(ip: str):
    if not _IP_RE.match(ip):
        raise HTTPException(400, f"Invalid IP: {ip}")
    if _PRIVATE.match(ip):
        raise HTTPException(400, "Private/reserved IP — no OSINT data available")

def _validate_domain(domain: str):
    if not _DOMAIN_RE.match(domain):
        raise HTTPException(400, f"Invalid domain: {domain}")

# ── Health ────────────────────────────────────────────────────────────────────
@app.get("/health", tags=["meta"])
async def health():
    return {"status": "ok", "version": "1.0.0", "ts": datetime.utcnow().isoformat()}

# ── IP Scan — Shodan InternetDB + ipinfo.io + AlienVault OTX ─────────────────
@app.get("/ip/{ip}", tags=["intelligence"])
async def scan_ip(ip: str):
    _validate_ip(ip)

    async with httpx.AsyncClient() as c:
        shodan_r, ipinfo_r, otx_r = await asyncio.gather(
            _get(c, f"https://internetdb.shodan.io/{ip}"),
            _get(c, f"https://ipinfo.io/{ip}/json"),
            _get(c, f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general", 15),
        )

    shodan = _safe_json(shodan_r) if (shodan_r and shodan_r.status_code == 200) else {}
    ipinfo = _safe_json(ipinfo_r) if (ipinfo_r and ipinfo_r.status_code == 200) else {}
    otx    = _safe_json(otx_r)    if (otx_r    and otx_r.status_code    == 200) else {}

    # Coordinates — ipinfo first, OTX fallback
    loc_raw = ipinfo.get("loc", "")
    lat, lng = 0.0, 0.0
    if loc_raw and "," in loc_raw:
        parts = loc_raw.split(",")
        try:
            lat, lng = float(parts[0]), float(parts[1])
        except ValueError:
            pass
    if not lat and not lng:
        lat = float(otx.get("latitude")  or 0)
        lng = float(otx.get("longitude") or 0)

    # Org / ASN
    raw_org = ipinfo.get("org", "") or ""
    org = re.sub(r"^AS\d+\s+", "", raw_org).strip() or otx.get("asn") or "Unknown"
    asn = raw_org or otx.get("asn") or None

    # Hostnames
    hostnames = list({
        *(shodan.get("hostnames") or []),
        *([ipinfo["hostname"]] if ipinfo.get("hostname") else []),
    })

    # Threat intel
    pulse_info   = otx.get("pulse_info") or {}
    threat_pulses = pulse_info.get("count", 0) if isinstance(pulse_info, dict) else 0

    return {
        "ip":           ip,
        "ports":        shodan.get("ports",    []),
        "cpes":         shodan.get("cpes",     []),
        "vulns":        shodan.get("vulns",    []),
        "tags":         shodan.get("tags",     []),
        "country":      ipinfo.get("country") or otx.get("country_code") or "??",
        "city":         ipinfo.get("city")    or otx.get("city") or None,
        "lat":          lat,
        "lng":          lng,
        "org":          org,
        "hostname":     hostnames[0] if hostnames else None,
        "hostnames":    hostnames,
        "asn":          asn,
        "threatPulses": threat_pulses,
    }

# ── DNS — Cloudflare DoH ──────────────────────────────────────────────────────
@app.get("/dns/{domain}", tags=["intelligence"])
async def dns_lookup(domain: str):
    _validate_domain(domain)

    record_types = ["A", "AAAA", "MX", "TXT", "NS", "CNAME"]
    DOH_HDRS = {"Accept": "application/dns-json"}

    async def _one(rtype: str):
        async with httpx.AsyncClient() as c:
            r = await _get(
                c,
                f"https://cloudflare-dns.com/dns-query?name={domain}&type={rtype}",
                8,
                DOH_HDRS,
            )
            if r and r.status_code == 200:
                try:
                    data = r.json()
                    return rtype, [
                        {"data": a["data"], "ttl": a["TTL"]}
                        for a in (data.get("Answer") or [])
                    ]
                except Exception:
                    pass
        return rtype, []

    results = await asyncio.gather(*[_one(t) for t in record_types])
    return {"domain": domain, "records": dict(results)}

# ── Subdomain Enumeration — crt.sh + HackerTarget + OTX ──────────────────────
@app.get("/subdomains/{domain}", tags=["intelligence"])
async def subdomains(domain: str):
    _validate_domain(domain)
    subs: set[str] = set()

    async with httpx.AsyncClient() as c:
        crt_r, ht_r, otx_r = await asyncio.gather(
            _get(c, f"https://crt.sh/?q=%.{domain}&output=json", 25),
            _get(c, f"https://api.hackertarget.com/hostsearch/?q={domain}", 15),
            _get(c, f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns", 15),
        )

    # crt.sh
    if crt_r and crt_r.status_code == 200:
        try:
            for entry in crt_r.json():
                for name in entry.get("name_value", "").split("\n"):
                    clean = name.strip().lstrip("*.")
                    if clean.endswith(f".{domain}") and clean != domain:
                        subs.add(clean)
        except Exception:
            pass

    # HackerTarget
    if ht_r and ht_r.status_code == 200:
        text = ht_r.text
        if "API count exceeded" not in text and "error" not in text.lower()[:30]:
            for line in text.splitlines():
                h = line.split(",")[0].strip()
                if h.endswith(f".{domain}") and "." in h:
                    subs.add(h)

    # OTX passive DNS
    if otx_r and otx_r.status_code == 200:
        try:
            for entry in _safe_json(otx_r).get("passive_dns", []):
                h = entry.get("hostname", "")
                if h.endswith(f".{domain}") and not h.startswith("*"):
                    subs.add(h)
        except Exception:
            pass

    return {"domain": domain, "count": len(subs), "subdomains": sorted(subs)}

# ── HTTP Headers ──────────────────────────────────────────────────────────────
@app.get("/headers", tags=["intelligence"])
async def http_headers(url: str = Query(..., description="Full URL or domain to probe")):
    if not url.startswith(("http://", "https://")):
        url = f"https://{url}"

    async with httpx.AsyncClient(follow_redirects=True) as c:
        try:
            r = await c.head(url, timeout=12, headers=BASE_HDRS)
        except httpx.TimeoutException:
            raise HTTPException(504, "Target timed out")
        except Exception as e:
            raise HTTPException(502, f"Could not reach {url}: {e}")

    hdrs = dict(r.headers)

    security_checks = {
        "strict_transport_security": "strict-transport-security" in hdrs,
        "x_frame_options":           "x-frame-options"           in hdrs,
        "x_content_type_options":    "x-content-type-options"    in hdrs,
        "content_security_policy":   "content-security-policy"   in hdrs,
        "x_xss_protection":          "x-xss-protection"          in hdrs,
        "referrer_policy":           "referrer-policy"            in hdrs,
        "permissions_policy":        "permissions-policy"         in hdrs,
    }
    score = round(sum(security_checks.values()) / len(security_checks) * 100)

    return {
        "url":      url,
        "status":   r.status_code,
        "server":   hdrs.get("server") or hdrs.get("x-powered-by"),
        "headers":  hdrs,
        "security": security_checks,
        "score":    score,
    }

# ── Findings — SQLite persistence ─────────────────────────────────────────────
@app.get("/findings", tags=["findings"])
async def get_findings(session_id: Optional[str] = None, limit: int = 500):
    with _db() as conn:
        if session_id:
            rows = conn.execute(
                "SELECT * FROM findings WHERE session_id=? ORDER BY ts DESC LIMIT ?",
                (session_id, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM findings ORDER BY ts DESC LIMIT ?", (limit,)
            ).fetchall()
    return {"findings": [dict(r) for r in rows]}

@app.post("/findings", tags=["findings"])
async def save_finding(body: dict):
    required = {"target", "finding", "severity"}
    if not required.issubset(body):
        raise HTTPException(422, f"Required fields: {', '.join(required)}")

    with _db() as conn:
        cur = conn.execute(
            """INSERT INTO findings
               (target, finding, severity, source, ts, session_id, raw)
               VALUES (?,?,?,?,?,?,?)""",
            (
                str(body["target"]),
                str(body["finding"]),
                str(body["severity"]),
                body.get("source"),
                body.get("ts", datetime.utcnow().isoformat()),
                body.get("session_id"),
                json.dumps(body.get("raw")),
            ),
        )
        conn.commit()
        return {"id": cur.lastrowid, "ok": True}

@app.delete("/findings/{finding_id}", tags=["findings"])
async def delete_finding(finding_id: int):
    with _db() as conn:
        conn.execute("DELETE FROM findings WHERE id=?", (finding_id,))
        conn.commit()
    return {"ok": True}

@app.delete("/findings", tags=["findings"])
async def clear_findings(session_id: Optional[str] = None):
    with _db() as conn:
        if session_id:
            conn.execute("DELETE FROM findings WHERE session_id=?", (session_id,))
        else:
            conn.execute("DELETE FROM findings")
        conn.commit()
    return {"ok": True}
