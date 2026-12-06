<div align="center">

```
████████╗██╗  ██╗███████╗     █████╗ ██╗     ███╗   ███╗██╗ ██████╗ ██╗  ██╗████████╗██╗   ██╗
╚══██╔══╝██║  ██║██╔════╝    ██╔══██╗██║     ████╗ ████║██║██╔════╝ ██║  ██║╚══██╔══╝╚██╗ ██╔╝
   ██║   ███████║█████╗      ███████║██║     ██╔████╔██║██║██║  ███╗███████║   ██║    ╚████╔╝
   ██║   ██╔══██║██╔══╝      ██╔══██║██║     ██║╚██╔╝██║██║██║   ██║██╔══██║   ██║     ╚██╔╝
   ██║   ██║  ██║███████╗    ██║  ██║███████╗██║ ╚═╝ ██║██║╚██████╔╝██║  ██║   ██║      ██║
   ╚═╝   ╚═╝  ╚═╝╚══════╝    ╚═╝  ╚═╝╚══════╝╚═╝     ╚═╝╚═╝ ╚═════╝ ╚═╝  ╚═╝   ╚═╝      ╚═╝
```

**Open-source OSINT & vulnerability intelligence platform — no API keys, no paywalls, no excuses.**

[![License: MIT](https://img.shields.io/badge/License-MIT-white.svg?style=flat-square)](LICENSE)
[![Legal](https://img.shields.io/badge/Legal-Framework-red?style=flat-square)](LEGAL.md)
[![React](https://img.shields.io/badge/React-19-61dafb?style=flat-square&logo=react)](https://react.dev)
[![Vite](https://img.shields.io/badge/Vite-5-646cff?style=flat-square&logo=vite)](https://vitejs.dev)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen?style=flat-square)](CONTRIBUTING.md)
[![Made by MattLpzZ](https://img.shields.io/badge/by-MattLpzZ-fff?style=flat-square)](https://github.com/MattLpzZ)

</div>

---

## What is The Almighty?

**The Almighty** is a browser-based OSINT and threat intelligence suite built for security researchers, pentesters, IT pros, and curious minds who want real data — fast, free, and without signing up for yet another SaaS.

It aggregates public data sources (Shodan InternetDB, ipinfo.io, AlienVault OTX, NVD CVE Database, crt.sh, HackerTarget, Cloudflare DoH and more) into a single unified workspace. Every scan is **passive** — no active exploitation, no port banging, no illegal activity. Just intelligence.

> Think of it as your terminal's smarter sibling: it looks better, remembers more, and doesn't require a PhD to operate.

---

## Tools

| Tool | Status | What it does |
|------|--------|-------------|
| **IP Scanner** | ✅ Live | Ports, CVEs, geolocation, threat intel — all from public APIs |
| **Web Recon** | ✅ Live | Subdomain enum, DNS records, exposed files, tech fingerprinting |
| **CVE Hunter** | ✅ Live | Search the NVD CVE database, match against targets |
| **Dork Generator** | ✅ Live | Generate Google/Bing dorks for a target, copy-ready |
| **Target Profiler** | ✅ Live | Build a full passive profile of a domain or IP |
| **BIN Checker** | ✅ Live | 5,800+ BIN/IIN lookup with Luhn validator |
| **HTTP Repeater** | ✅ Live | Inspect and replay HTTP requests |
| **Username Hunter** | 🔜 Coming | Scan 200+ platforms for a username in seconds |
| **Email OSINT** | 🔜 Coming | Breach lookup, associated accounts, deliverability |
| **Phone Lookup** | 🔜 Coming | Carrier, region, reputation from public registries |
| **Link Checker** | 🔜 Coming | Phishing/malware verdict + reputation analysis |
| **Breach Scope** | 🔜 Coming | Full HIBP integration + GitHub secret leak detection |

---

## Why another OSINT tool?

Good question. Here's what makes this different:

- **Persistent findings** — results are stored locally and tracked across sessions. You're not re-scanning the same target every time you open the tab.
- **Zero friction** — no API key required for the core tools. Open, scan, done.
- **Unified workspace** — all tools share the same target context. Set a domain once, every tool knows about it.
- **Self-hostable backend** — optionally deploy the FastAPI backend for server-side scanning with real Nmap and deeper enumeration.
- **Built to grow** — module system is dead simple. Adding a new tool is a few lines of code. We want YOUR tools in here.

---

## Quick Start

```bash
git clone https://github.com/MattLpzZ/the-almighty.git
cd the-almighty/netscope

npm install        # or pnpm install / bun install
npm run dev        # → http://localhost:5173
```

No `.env` required for the free-tier tools. Optional backend:

```bash
# Requires Python 3.11+
cd backend
pip install -r requirements.txt
uvicorn main:app --reload   # → http://localhost:8000
```

Then set `VITE_API_URL=http://localhost:8000` in `.env` to unlock server-side scans.

---

## Stack

| Layer | Tech |
|-------|------|
| Frontend | React 19 + Vite 5 |
| Data viz | D3.js + TopoJSON (globe map) |
| Styling | Pure CSS — no Tailwind, no component library |
| Backend (optional) | Python FastAPI + ChromaDB |
| Data sources | Shodan InternetDB · ipinfo.io · AlienVault OTX · NVD · crt.sh · HackerTarget · Cloudflare DoH |

---

## Contributing

This project is **deliberately unfinished** — and that's an invitation, not a bug.

There are 6 tools marked as *coming soon*. Each one is a good first contribution. The architecture is straightforward: a page component, a utility module, an entry in the sidebar. If you've built something with a public API before, you can ship a tool here.

**Ways to get involved:**

- **Build a tool** — pick a coming-soon item or propose something new. Open an issue first so we can align on the design before you code.
- **Improve existing tools** — better API coverage, smarter parsing, edge case handling.
- **Design feedback** — the UI is opinionated. Disagree? Open an issue and make your case.
- **Data sources** — know of a public API that should be in here? Tell us.
- **Bug reports** — found something broken? Open an issue with a target example (use public IP ranges like `45.33.32.156` to avoid legal grey areas).

```bash
# Fork, branch, build, PR
git checkout -b feat/username-hunter
# ... build your thing ...
git push origin feat/username-hunter
# Open a PR → describe what it does and what API it hits
```

No CLA. No contributor agreement. Just a PR and a conversation.

---

## Roadmap

**v0.1 (current)** — Core intelligence tools, globe map, findings persistence, disclaimer gate

**v0.2** — Username Hunter + Email OSINT + Phone Lookup (community sprint — want in? grab an issue)

**v0.3** — Breach Scope full HIBP integration + GitHub secret scanner

**v0.4** — Report export (PDF/JSON) · Scheduled scans · Findings diff across sessions

**v1.0** — Stable API, plugin system, full self-hosted backend docs

> Roadmap is a direction, not a contract. It changes based on what the community actually builds.

---

## Legal & Ethics

The Almighty uses **publicly available data only**. It does not:
- Perform active port scanning or exploitation
- Send packets to targets directly
- Store or transmit your queries to third-party services beyond the documented APIs

**You** are responsible for what you scan. Only use this tool against systems you own or have explicit written authorization to test. Unauthorized reconnaissance may violate the CFAA, GDPR, or local equivalents.

> Read the disclaimer in the app. It's not just legalese — it means something.

---

## Legal

The Almighty follows the same legal model as Nmap, Metasploit, and Burp Suite: **the tool is neutral — the operator is responsible.**

- All data comes from public sources. No active scanning is performed.
- Using this tool is legally equivalent to searching an IP on shodan.io from your browser.
- Acting on intelligence gathered here against unauthorized targets may violate CFAA, Ley 53-07, GDPR, or local equivalents.
- The developers bear zero liability for user actions. Full responsibility rests with the operator.

**→ Read the full framework: [LEGAL.md](LEGAL.md)**  
**→ Responsible disclosure: [SECURITY.md](SECURITY.md)**

---

## License

MIT — do whatever you want, attribution appreciated.

---

<div align="center">

Built by **[MattLpzZ](https://github.com/MattLpzZ)** · Dominican Republic 🇩🇴

*Star the repo if you find it useful. Open an issue if you don't.*

</div>
