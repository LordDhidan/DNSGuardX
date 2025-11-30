# DNSGuardX – Multi-Feed DNS Threat Intelligence Checker

## Overview

**DNSGuardX** is a lightweight Python tool that checks domains against multiple public **Threat Intelligence (TI)** feeds (C2, malware, and malicious URLs).

It simulates how **DNS security solutions**, **secure web gateways**, and **defensible architectures** (as taught in **SANS SEC530**) can block malicious domains at the DNS layer using external TI feeds.

---

## Features

- Uses **multiple public TI feeds** (CyberCrime Tracker, URLHaus).
- Extracts domains from URLs and raw feed data.
- Stores a merged local database of malicious domains.
- Fast in-memory lookups using Python `set`.
- Works offline after the first feed update.
- Optional JSON report output for integrations.
- Simple CLI interface (perfect for demos and labs).

---

## Architecture (High Level)

1. **Threat Feed Fetch**
   - Sources:
     - `https://cybercrime-tracker.net/all.php`
     - `https://urlhaus.abuse.ch/downloads/text/`
   - Content: URLs / indicators of C2 and malware distribution.

2. **Domain Extraction & Normalization**
   - Convert feed lines into clean domains using URL parsing.
   - Deduplicate and store them in per-feed files (under `feeds/`).
   - Merge all domains into `feeds/merged.txt`.

3. **Domain Check**
   - User inputs a domain (e.g., `bad-domain.com`).
   - Tool checks if it exists in the merged malicious domains set.
   - Outputs:
     - CLEAN
     - MALICIOUS (with visual red alert and optional JSON report)

This demonstrates **defensible security architecture** by placing detection and blocking logic at a DNS/lookup layer, enriched by multiple threat intelligence signals.

---

## Requirements

- Python **3.8+**
- Internet access (for the first `update` only).
- Python packages:
  - `requests`

Install dependencies:

```bash
pip install -r requirements.txt
```

---

## Project Structure

```text
DNSGuardX/
│
├── dnsguardx.py           # Main tool
├── README.md              # Documentation
├── requirements.txt       # Python dependencies
│
├── feeds/                 # TI cache (auto-created/updated)
│   ├── cybercrime_tracker.txt
│   ├── urlhaus.txt
│   └── merged.txt
│
└── examples/
    ├── clean_example.txt
    ├── malicious_example.txt
    └── json_output_example.json
```

> Note: `feeds/` files are created after running the `update` command for the first time.

---

## Usage

From inside the `DNSGuardX` folder:

### 1. Install Requirements

```bash
pip install -r requirements.txt
```

### 2. Update All Threat Feeds

```bash
python dnsguardx.py update
```

Example output:

```text
[+] Updating all threat intelligence feeds...

[+] Fetching feed: cybercrime_tracker (https://cybercrime-tracker.net/all.php)
[✓] cybercrime_tracker: 1500 domains loaded.

[+] Fetching feed: urlhaus (https://urlhaus.abuse.ch/downloads/text/)
[✓] urlhaus: 5000 domains loaded.

[🔥] Total merged domains: 6500 malicious indicators.
[✓] Update complete.
```

---

### 3. Check a Domain

```bash
python dnsguardx.py example.com
```

Example (clean domain):

```text
[✓] CLEAN: example.com
```

Example (malicious domain):

```text
[🚨] MALICIOUS DOMAIN BLOCKED: habertjohnson.top
```

---

### 4. Generate a JSON Report

```bash
python dnsguardx.py habertjohnson.top --json
```

Example `scan_result.json`:

```json
{
    "domain": "habertjohnson.top",
    "malicious": true,
    "sources": [
        "cybercrime_tracker",
        "urlhaus"
    ]
}
```

---

## Relation to SANS SEC530

This project demonstrates several key **SEC530** concepts:

- **Defensible Security Architecture**  
  - Adds a control point at the DNS/lookup layer for early detection/blocking.

- **Threat Intelligence Integration**  
  - Uses publicly available TI feeds to enrich detection logic.

- **Layered Defense**  
  - Can be combined with firewalls, proxies, and EDR solutions as part of a broader layered strategy.

- **Measurable and Repeatable Control**  
  - Easy to test (before/after), document, and tune.

You can present this tool as a **practical building block** of a DNS firewall / secure web gateway, suitable for lab environments and demonstrations.

---

## Author

**Name:** Dhaidan Al-Jomah  
**Project:** DNSGuardX – Multi-Feed DNS Threat Intelligence Checker  
**Course:** SANS SEC530 – Defensible Security Architecture & Engineering  
**Year:** 2025
