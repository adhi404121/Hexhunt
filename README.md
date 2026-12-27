# HexHunt

HexHunt is an expert level terminal hunting tool for authorized web security testing. Give it one URL and it maps the attack surface, checks safe security controls, fingerprints technology, and matches detected products with CVE intelligence ranked by CVSS, CISA KEV and EPSS.

It is inspired by modular security frameworks and CVE intelligence maps, but the code and checks are original. HexHunt does not run exploits, brute force logins, dump data, or send destructive payloads.

## What it checks

- DNS records and resolved addresses
- TLS protocol, cipher, certificate names and expiry
- HTTP status, redirects and response timing
- Security headers including HSTS, CSP, frame protection and referrer policy
- Cookie flags including Secure, HttpOnly and SameSite
- CORS mistakes
- Technology fingerprinting from headers, generator tags, scripts and page markers
- Version detection where the target publicly exposes it
- CVE matching through the National Vulnerability Database
- Known exploited status through CISA KEV
- Exploit likelihood through FIRST EPSS
- Links, endpoints, parameters and forms
- POST forms without an obvious CSRF token
- Password forms submitting over HTTP
- Benign canary reflection on existing query parameters
- robots.txt, sitemap.xml and security.txt
- Public API documentation hints
- Sensitive path status checks in deep mode, without storing file bodies
- Common TCP ports in deep or port mode
- Subdomains from certificate transparency in deep or subdomain mode
- Live CVE feed, latest CVEs from NVD ranked with CVSS, CISA KEV and EPSS, alone or after a hunt
- Subdomain map, certificate transparency subdomains as a tree with resolved addresses
- Screenshot report card, a shareable PNG summary, SVG when Pillow is not installed
- Terminal, JSON, Markdown and HTML reports
- A simple risk score from 0 to 100

## Safety rules

Only use HexHunt on systems you own, or on in-scope assets in an authorized bug bounty or penetration testing program such as HackerOne or Intigriti. Always check the program scope, rules, rate limits and safe harbor terms before you run it, and never test out-of-scope assets.

CVE matches are leads, not proof. A product name or version found in a page can be old, custom, backported or wrong. Confirm the exact version and vendor advisory before reporting a vulnerability.

## Requirements

- Python 3.10 or newer
- Internet access for target checks and CVE intelligence
- No third party Python packages

## Installation

### One click install

Linux and macOS:

```bash
curl -fsSL https://raw.githubusercontent.com/adhi404121/Hexhunt/main/install.sh | bash
```

Windows PowerShell:

```powershell
irm https://raw.githubusercontent.com/adhi404121/Hexhunt/main/install.ps1 | iex
```

The installer uses pipx when available, otherwise pip for your user, then verifies with `hexhunt --version`.

### Option 1, pipx

```bash
pipx install git+https://github.com/adhi404121/Hexhunt.git
hexhunt --version
```

### Option 2, pip from GitHub

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install git+https://github.com/adhi404121/Hexhunt.git
hexhunt --version
```

On Windows PowerShell, activate the environment with `.venv\Scripts\Activate.ps1`.

### Option 3, clone and install

```bash
git clone https://github.com/adhi404121/Hexhunt.git
cd Hexhunt
python3 -m venv .venv
source .venv/bin/activate
pip install .
hexhunt --version
```

### Option 4, run without installing

```bash
git clone https://github.com/adhi404121/Hexhunt.git
cd Hexhunt
python3 -m hexhunt https://example.com
```

### Option 5, Docker

```bash
git clone https://github.com/adhi404121/Hexhunt.git
cd Hexhunt
docker build -t hexhunt .
docker run --rm hexhunt https://example.com
```

## Quick start

Basic hunt:

```bash
hexhunt https://example.com
```

Deep hunt with sensitive path status checks, common ports and subdomains:

```bash
hexhunt https://your-lab.example --deep
```

Save all report formats:

```bash
hexhunt https://your-lab.example --deep --json report.json --md report.md --html report.html
```

Skip CVE intelligence for a faster local check:

```bash
hexhunt https://your-lab.example --no-cve
```

Only add port scanning:

```bash
hexhunt https://your-lab.example --ports
```

Only add subdomain discovery:

```bash
hexhunt https://your-lab.example --subdomains
```

Subdomain map with resolved addresses:

```bash
hexhunt https://your-lab.example --subdomain-map
```

Live CVE feed, latest CVEs with CVSS, KEV and EPSS:

```bash
hexhunt --feed
hexhunt --feed --feed-days 7 --keyword wordpress --md feed.md
hexhunt https://your-lab.example --feed
```

Screenshot report card to share:

```bash
hexhunt https://your-lab.example --deep --feed --screenshot report.png
```

## Command options

```text
hexhunt URL [options]

--deep          Sensitive paths, common ports and subdomains
--ports         Scan common TCP ports
--subdomains    Certificate transparency subdomains
--no-cve        Skip NVD, CISA KEV and EPSS
--timeout N     Request timeout in seconds, default 10
--threads N     Parallel path checks, default 12
--json PATH     Save JSON report
--md PATH       Save Markdown report
--html PATH     Save HTML report
--feed          Live CVE feed from NVD with KEV and EPSS
--feed-days N   Feed window in days, default 2
--feed-limit N  Max feed entries, default 20
--keyword WORD  Feed keyword, for example wordpress
--subdomain-map Subdomain tree with resolved addresses
--screenshot P  Save screenshot report card, PNG or SVG
--quiet         Hide the banner
--version       Show version
```

## Example output

```text
Target : https://example.com/
Status : 200  Final: https://example.com/
Score  : 82/100
Tech   : nginx
Surface: 12 endpoints, 3 parameters, 1 forms, 0 subdomains

Findings
[MEDIUM  ] Content Security Policy missing
           content-security-policy header not present
           Fix: Add a restrictive CSP and test it in report-only mode first.
```

## How CVE ranking works

1. HexHunt fingerprints public technology and version signals.
2. It searches the National Vulnerability Database for matching products.
3. It keeps high CVSS results and known exploited results.
4. It checks CISA KEV for exploitation in the wild.
5. It checks FIRST EPSS for exploitation likelihood.
6. It sorts KEV first, then CVSS, then EPSS.

This gives a practical hunting order. Patch known exploited and high CVSS issues first, then verify lower priority leads.

## Recommended hunting workflow

1. Confirm scope and permission.
2. Run a basic hunt.
3. Review technology and version evidence.
4. Check KEV and high CVSS leads against the real installed version.
5. Review endpoints, parameters and forms manually.
6. Test access control with your own test accounts.
7. Save JSON and Markdown reports for notes.
8. Report only confirmed issues with clear impact.

## Development

```bash
git clone https://github.com/adhi404121/Hexhunt.git
cd Hexhunt
python3 -m venv .venv
source .venv/bin/activate
pip install pytest
pytest -q
```

## Project structure

```text
install.sh     One click install, Linux and macOS
install.ps1    One click install, Windows
hexhunt/
  cli.py       Terminal interface
  core.py      Hunting engine, fingerprinting, CVE intelligence and reports
tests/
  test_core.py Unit tests
examples/
  README.md    Usage examples
```

## Data sources

- National Vulnerability Database API
- CISA Known Exploited Vulnerabilities catalog
- FIRST EPSS API
- crt.sh certificate transparency search

## License

MIT. See [LICENSE](LICENSE).

## Disclaimer

Use HexHunt only for lawful security testing on your own systems or in-scope HackerOne, Intigriti or similar authorized program assets. You are responsible for your scope, permission and actions.
