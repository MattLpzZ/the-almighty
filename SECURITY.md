# Security Policy — The Almighty

## Responsible Use

The Almighty is an OSINT aggregation tool built for the security community. We expect all users to operate within the law and within the ethical boundaries of the security research community.

**If you are unsure whether your use case is authorized — it probably isn't. Stop and get written permission first.**

---

## Supported Versions

| Version | Supported |
|---------|-----------|
| `main` branch | ✅ Active |
| Older forks/clones | ❌ Not maintained |

Always use the latest commit from `main`. Older deployments may contain unfixed issues.

---

## Reporting a Vulnerability in The Almighty

If you discover a security vulnerability **in this tool itself** (not in a target you scanned), please disclose it responsibly.

### Do

- Open a **private** GitHub Security Advisory at:  
  `https://github.com/MattLpzZ/the-almighty/security/advisories/new`
- Include: description, steps to reproduce, potential impact, suggested fix (if any)
- Give us reasonable time to respond (72 hours) and patch (14 days) before public disclosure

### Do Not

- Open a public issue with exploit details
- Use the vulnerability to access data you are not authorized to access
- Disclose publicly before a fix is released

We take reports seriously. Valid findings will be credited in the release notes.

---

## Scope

Vulnerabilities we want to hear about:

- XSS or injection in the frontend that could affect users of a self-hosted instance
- Backend API endpoints that expose data beyond their intended scope
- Dependency vulnerabilities with active exploits (CVSSv3 ≥ 7.0)
- Logic flaws that bypass the authorization disclaimer

Out of scope:

- Findings from scanning third-party infrastructure (Shodan, ipinfo, OTX) — report those to them
- Self-inflicted issues from misconfigured self-hosted deployments
- Rate limiting of public APIs — these are intentional provider-side limits
- Theoretical attacks with no practical exploit path

---

## Ethical Use Reminder

The security community depends on trust. Tools like The Almighty exist because researchers need them — and because developers publish them in good faith.

Misusing this tool harms that trust and puts future open-source security tooling at risk.

> "With great power comes great responsibility."  
> — Every pentest report ever written.

---

## Legal Framework

See [LEGAL.md](./LEGAL.md) for the full liability and authorized-use framework.

The Almighty adopts the same responsible disclosure and legal model used by:
- [Nmap Security Scanner](https://nmap.org/book/legal-issues.html)
- [Metasploit Framework](https://github.com/rapid7/metasploit-framework/blob/master/LEGAL)
- [OWASP Tools](https://owasp.org/about/)
