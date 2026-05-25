# WebVulnScan

[![CI](https://github.com/your-org/webvulnscan/actions/workflows/ci.yml/badge.svg)](https://github.com/your-org/webvulnscan/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**WebVulnScan** is a production-grade, detection-focused web vulnerability scanner designed for cybersecurity portfolios, GitHub showcases, and technical interviews. It performs automated reconnaissance, crawling, and modular security testing with professional reporting.

> ⚠️ **Legal disclaimer:** Only scan systems you own or have **explicit written authorization** to test. Unauthorized scanning may violate computer crime laws (e.g., CFAA, Computer Misuse Act). This tool is for **education and authorized assessments only**.

![Dashboard Placeholder](docs/images/dashboard-placeholder.png)
*Screenshot placeholder: add `docs/images/dashboard-placeholder.png` after running a scan*

---

## Features

### Core scanning
- Single URL, multiple URLs, or domain input (file-based target lists supported)
- Automated reconnaissance (DNS resolution, HTTP fingerprinting)
- **SQL injection** detection (error-based + differential, non-destructive)
- **Cross-site scripting (XSS)** detection (canary payloads, no exploitation)
- **Security headers** analysis (HSTS, CSP, X-Frame-Options, etc.)
- **Sensitive files/directories** probing with signature matching
- **SSL/TLS** configuration checks (protocol version, cert expiry, weak ciphers)
- **TCP port scanning** for common services
- **Authentication weakness** signals (Basic Auth, login forms)
- **Misconfiguration** detection (CORS, cookies, debug leakage, directory listing)

### Advanced capabilities
- Multi-threaded/async HTTP engine with rate limiting, retries, and timeouts
- Web spider/crawler with form, parameter, and query-string discovery
- Custom wordlists and payloads (`data/wordlists`, `data/payloads`)
- Severity classification + **CVSS v3.1** scoring templates
- Risk summary dashboard (CLI)
- Reports: **HTML**, **JSON**, **PDF**, **SIEM** (ECS-style JSON)
- Timestamped scan history
- Verbose/debug logging
- Optional authenticated scanning (Basic Auth, cookies, bearer tokens)
- Technology fingerprinting
- WAF detection
- REST API + lightweight web dashboard

---

## Installation

### Quick setup (Windows)

```powershell
git clone https://github.com/your-org/webvulnscan.git
cd webvulnscan
.\scripts\setup.ps1
.\.venv\Scripts\Activate.ps1
```

### Quick setup (Linux/macOS)

```bash
git clone https://github.com/your-org/webvulnscan.git
cd webvulnscan
chmod +x scripts/setup.sh && ./scripts/setup.sh
source .venv/bin/activate
```

### Docker

```bash
docker build -t webvulnscan .
docker compose run webvulnscan scan -u https://your-authorized-target.com --format html json
```

---

## Usage

### Basic scan

```bash
webvulnscan scan -u https://example.com
```

### Multiple targets

```bash
webvulnscan scan -u https://app.example.com -u https://api.example.com
webvulnscan scan -f samples/targets.txt
webvulnscan scan -d example.com
```

### Full assessment with reports

```bash
webvulnscan scan -u https://localhost:3000 \
  --format html json pdf siem \
  -o ./reports \
  --threads 25 \
  --verbose
```

### Skip modules / custom config

```bash
webvulnscan scan -u https://example.com -c config/default.yaml --skip port_scan
webvulnscan scan -u https://example.com --no-crawl --auth-user admin --auth-pass secret
```

### View history

```bash
webvulnscan history --limit 20
```

### API server

```bash
webvulnscan serve --host 127.0.0.1 --port 8080
curl -X POST http://127.0.0.1:8080/scan -H "Content-Type: application/json" \
  -d '{"target": "https://your-authorized-target.com"}'
```

### Web dashboard

```bash
webvulnscan dashboard --port 5000
# Open http://127.0.0.1:5000
```

---

## Architecture

```
webvulnscan/
├── src/webvulnscan/
│   ├── cli.py              # Click CLI, banner, progress, dashboard
│   ├── core/
│   │   ├── engine.py       # Scan orchestration
│   │   ├── finding.py      # Findings, CVSS, risk summary
│   │   └── target.py       # Input validation
│   ├── crawlers/
│   │   └── spider.py       # Spider, forms, injection points
│   ├── scanners/           # Modular vulnerability checks
│   ├── reporters/          # HTML, JSON, PDF, SIEM export
│   ├── api/                # FastAPI REST interface
│   └── dashboard/          # Lightweight results UI
├── config/default.yaml
├── data/wordlists|payloads
└── tests/
```

```mermaid
flowchart LR
    CLI[CLI / API] --> Engine[Scan Engine]
    Engine --> Crawler[Web Spider]
    Engine --> Scanners[Scanner Modules]
    Crawler --> Scanners
    Scanners --> Findings[Findings + CVSS]
    Findings --> Reports[HTML / JSON / PDF / SIEM]
    Findings --> History[Scan History]
```

| Module | Purpose |
|--------|---------|
| `ReconScanner` | DNS, HTTP reachability |
| `WebSpider` | Page discovery, forms, parameters |
| `SQLInjectionScanner` | Safe SQLi detection |
| `XSSScanner` | Reflected XSS canary tests |
| `SecurityHeadersScanner` | Missing/insecure headers |
| `SensitiveFilesScanner` | Path enumeration |
| `SSLTLSScanner` | Certificate and protocol checks |
| `PortScanner` | TCP service discovery |
| `WAFDetector` | WAF fingerprinting |
| `FingerprintScanner` | Technology stack detection |

---

## Configuration

- **YAML:** `config/default.yaml`
- **Environment:** copy `.env.example` → `.env` (`WVS_*` variables)
- **CLI overrides:** `--threads`, `--timeout`, `--format`, `--skip`

---

## Testing

Use isolated lab apps (Juice Shop, DVWA, WebGoat) — see `samples/README.md`.

```bash
pytest tests/ -v
ruff check src tests
```

---

## Sample output

After a scan, reports are written to `reports/` and history to `history/`:

```
reports/scan_20260515_120000_a1b2c3d4.html
reports/scan_20260515_120000_a1b2c3d4.json
history/scan_20260515_120000_a1b2c3d4.json
```

---

## Ethics & safety

- **Detection-only:** no data exfiltration, exploitation, or destructive payloads
- Rate limiting and request caps reduce impact on targets
- Confidence scores help reduce false positives
- Always obtain **written authorization** before scanning

---

## Future improvements

- [ ] Authenticated crawl sessions (form login workflows)
- [ ] OpenAPI/Swagger-driven endpoint discovery
- [ ] OWASP ZAP-compatible export format
- [ ] Scheduled scans and diff reports
- [ ] Plugin system for custom scanner modules
- [ ] Machine-learning false-positive reduction
- [ ] Burp Suite integration

---

## License

MIT License — see [LICENSE](LICENSE).
