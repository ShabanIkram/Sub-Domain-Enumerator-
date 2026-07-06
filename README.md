# 🔍 SubDomain Enumerator

A **professional-grade subdomain enumeration toolkit** combining passive OSINT from certificate transparency logs, threat intelligence feeds, and DNS datasets with active DNS brute-forcing. Built for penetration testers, bug bounty hunters, and security researchers.
# 🔍 SubDomain Enumerator

```text
╔══════════════════════════════════════════════════════════════╗
║                                                              ║
║   ███████╗██╗   ██╗██████╗ ██████╗  ██████╗ ███╗   ███╗    ║
║   ██╔════╝██║   ██║██╔══██╗██╔══██╗██╔═══██╗████╗ ████║    ║
║   ███████╗██║   ██║██║  ██║██████╔╝██║   ██║██╔████╔██║    ║
║   ╚════██║██║   ██║██║  ██║██╔══██╗██║   ██║██║╚██╔╝██║    ║
║   ███████║╚██████╔╝██████╔╝╚██████╔╝╚██████╔╝██║ ╚═╝ ██║    ║
║   ╚══════╝ ╚═════╝ ╚═════╝  ╚═════╝  ╚═════╝ ╚═╝     ╚═╝    ║
║                                                              ║
║             SubDomain Enumerator  v2.0                       ║
║        Passive + Active Reconnaissance Toolkit               ║
║                                                              ║
╚══════════════════════════════════════════════════════════════╝
## ✨ Features

### 🕵️ Passive Enumeration (6 sources)
| Source | Type | Description |
|---|---|---|
| **crt.sh** | Certificate Transparency | Queries SSL/TLS certificate logs |
| **AlienVault OTX** | Threat Intelligence | Open Threat Exchange passive DNS |
| **HackerTarget** | DNS Dataset | Forward DNS record search |
| **RapidDNS** | DNS Dataset | Scrapes multi-page DNS records |
| **BufferOver** | DNS Dataset | Historical FDNS/RDNS records |
| **urlscan.io** | Scan Archive | Subdomains from URL scan history |

### ⚡ Active Enumeration
- DNS brute-force with configurable wordlist
- Parallel async resolution via `dnspython` + Google DoH fallback
- Wildcard DNS detection to reduce false positives

### 🌐 Recon Per Subdomain
- **DNS Records**: A, AAAA, CNAME, MX, NS (all resolved in parallel)
- **HTTP Validation**: Status code, server header, page title, response time
- **IP Resolution**: IPv4 + IPv6 address extraction
- **PTR Reverse Lookup** (optional)

### 📦 Output & UX
- **Rich terminal output** — colourised, tabulated results
- **Live progress bar** via `tqdm` during enumeration phases
- **Export formats**: TXT, CSV, JSON
- **Graceful Ctrl+C** handling — press once to finish gracefully, twice to force

### 🧱 Architecture
- Fully modular (passive, active, DNS, HTTP, exporter modules)
- Async-first design using `asyncio` + `aiohttp` + `dnspython.asyncresolver`
- PEP 8 compliant with type hints and docstrings throughout
- Comprehensive error handling, retry logic, and rate limiting

## 📦 Installation

```bash
# Clone the repository
git clone https://github.com/ShabanIkram/SubDomain-Enumerator.git
cd SubDomain-Enumerator

# Create virtual environment (recommended)
python3 -m venv .venv
source .venv/bin/activate  # or `.venv\Scripts\activate` on Windows

# Install dependencies
pip install -r requirements.txt