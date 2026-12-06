# Legal Notice — The Almighty

**Effective date:** December 2024  
**Maintained by:** MattLpzZ (soymattlpzz.com)

---

## 1. Nature of the Tool

The Almighty is an open-source OSINT (Open Source Intelligence) aggregation tool. It does **not** perform active network scanning, exploitation, or any form of unauthorized access to computer systems.

All data displayed by The Almighty is retrieved exclusively from publicly accessible third-party sources:

| Source | Nature | URL |
|--------|--------|-----|
| Shodan InternetDB | Public vulnerability database | internetdb.shodan.io |
| ipinfo.io | Public IP geolocation API | ipinfo.io |
| AlienVault OTX | Public threat intelligence | otx.alienvault.com |
| NVD (NIST) | Public CVE database | nvd.nist.gov |
| crt.sh | Public certificate transparency | crt.sh |
| Cloudflare DoH | Public DNS resolver | cloudflare-dns.com |

Querying these services is legally equivalent to searching the same information in a web browser. The tool acts as an aggregation layer — it does not generate, modify, or store any data about third-party systems.

---

## 2. Authorized Use Only

The Almighty is designed exclusively for:

- **Security research** on systems you own or control
- **Penetration testing** under a signed written agreement with the system owner
- **Educational purposes** in controlled, authorized environments
- **Defensive security** — monitoring your own infrastructure
- **CTF (Capture The Flag)** competitions within their defined scope

**Before using any intelligence gathered by this tool against any target, you must have explicit, documented authorization from the legal owner of that system.**

---

## 3. Prohibited Uses

The following uses are strictly prohibited and violate these terms:

- Unauthorized reconnaissance of systems, networks, or organizations
- Facilitating attacks, intrusions, or unauthorized access to any system
- Stalking, harassment, or surveillance of individuals
- Corporate espionage or competitive intelligence gathering without authorization
- Any use that violates the Computer Fraud and Abuse Act (CFAA), GDPR, Ley 53-07, or equivalent laws in your jurisdiction
- Automated mass querying of third-party APIs beyond their published rate limits
- Redistribution of tool output as proprietary threat intelligence without attribution

---

## 4. Disclaimer of Warranty

THE ALMIGHTY IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, AND NON-INFRINGEMENT.

THE DEVELOPERS AND CONTRIBUTORS MAKE NO WARRANTY THAT:
- THE TOOL WILL MEET YOUR REQUIREMENTS
- THE DATA PROVIDED IS ACCURATE, COMPLETE, OR CURRENT
- THE TOOL WILL BE ERROR-FREE OR UNINTERRUPTED
- ANY RESULTS OBTAINED ARE SUITABLE FOR ANY PARTICULAR PURPOSE

---

## 5. Limitation of Liability

IN NO EVENT SHALL THE AUTHORS, MAINTAINERS, OR CONTRIBUTORS BE LIABLE FOR ANY CLAIM, DAMAGES, OR OTHER LIABILITY — WHETHER IN CONTRACT, TORT, OR OTHERWISE — ARISING FROM, OUT OF, OR IN CONNECTION WITH THE SOFTWARE OR THE USE OF OR OTHER DEALINGS IN THE SOFTWARE.

**This includes but is not limited to:**
- Legal consequences resulting from misuse by end users
- Damages caused by acting on intelligence data displayed by the tool
- Losses resulting from inaccurate or outdated data from third-party sources
- Regulatory fines, penalties, or legal costs incurred by users

**The user assumes full legal, civil, and criminal responsibility for all actions taken using this tool.**

---

## 6. User Acknowledgment

By running, deploying, or using The Almighty in any form, you explicitly acknowledge and agree that:

1. You have read and understood this legal notice in its entirety
2. You are a security professional, researcher, or student acting within legal boundaries
3. You will only use this tool against systems you own or have explicit written authorization to test
4. You accept sole and complete legal responsibility for your use of this tool
5. The developers bear no responsibility for any consequences of your use

This acknowledgment is also captured in-app via the mandatory disclaimer screen, which must be accepted before accessing any functionality.

---

## 7. Third-Party Services

The Almighty relies on third-party APIs. Your use of this tool is also subject to the terms of service of those providers:

- [Shodan Terms of Service](https://account.shodan.io/terms)
- [ipinfo.io Terms](https://ipinfo.io/terms-of-service)
- [AlienVault OTX Terms](https://otx.alienvault.com/api)
- [NVD Terms of Use](https://nvd.nist.gov/general/privacy-statement)

The developers of The Almighty are not affiliated with any of these services.

---

## 8. Data Privacy

The Almighty does **not**:
- Collect, store, or transmit user data to any server operated by its developers
- Log queries, targets, or results (unless you deploy the optional self-hosted backend)
- Share usage analytics or telemetry

If you deploy the optional FastAPI backend, findings are stored locally in an SQLite database on your infrastructure. You are responsible for the security of that data.

---

## 9. Jurisdiction

This legal notice is governed by the laws applicable in the jurisdiction where the user operates. The developers make no representation that this tool or its use is appropriate or lawful in all jurisdictions.

If you are unsure whether your intended use is legal in your jurisdiction, consult a qualified attorney before proceeding.

---

## 10. Contact & Responsible Disclosure

Found a vulnerability in The Almighty itself? See [SECURITY.md](./SECURITY.md).

For legal inquiries: open an issue on [GitHub](https://github.com/MattLpzZ/the-almighty/issues) marked `[LEGAL]`.

---

*The Almighty follows the same legal model as established security tools including Nmap, Metasploit Framework, and Burp Suite Community Edition — neutral tooling, user responsibility.*
