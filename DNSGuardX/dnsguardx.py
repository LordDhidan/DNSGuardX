import requests
import sys
import os
import json
from urllib.parse import urlparse

# ==============================
# DNSGuardX - Multi-Feed DNS Threat Intelligence Checker
# ==============================

FEEDS = {
    "cybercrime_tracker": "https://cybercrime-tracker.net/all.php",
    "urlhaus": "https://urlhaus.abuse.ch/downloads/text/",
}

FEEDS_DIR = "feeds"
MERGED_FILE = os.path.join(FEEDS_DIR, "merged.txt")

os.makedirs(FEEDS_DIR, exist_ok=True)


def extract_domain(url: str):
    """Extract domain from URL or raw string."""
    if not url:
        return None
    if "://" not in url:
        url = "http://" + url
    try:
        parsed = urlparse(url)
        return parsed.netloc.lower()
    except Exception:
        return None


def update_all_feeds():
    print("[+] Updating all threat intelligence feeds...\n")
    all_domains = set()

    for feed_name, url in FEEDS.items():
        print(f"[+] Fetching feed: {feed_name} ({url})")
        try:
            # verify=False to avoid SSL issues on misconfigured systems.
            # In production, certificate verification SHOULD be enabled.
            response = requests.get(url, timeout=25, verify=False)
        except Exception as e:
            print(f"[!] Error fetching {feed_name}: {e}\n")
            continue

        if response.status_code != 200:
            print(f"[!] Failed to fetch {feed_name}: HTTP {response.status_code}\n")
            continue

        domains = set()
        for line in response.text.split("\n"):
            line = line.strip()
            if not line or line.startswith("#"):
                continue

            domain = extract_domain(line)
            if domain:
                domains.add(domain)
                all_domains.add(domain)

        feed_path = os.path.join(FEEDS_DIR, f"{feed_name}.txt")
        with open(feed_path, "w", encoding="utf-8") as f:
            for d in sorted(domains):
                f.write(d + "\n")

        print(f"[✓] {feed_name}: {len(domains)} domains loaded.\n")

    with open(MERGED_FILE, "w", encoding="utf-8") as f:
        for d in sorted(all_domains):
            f.write(d + "\n")

    print(f"[🔥] Total merged domains: {len(all_domains)} malicious indicators.")
    print("[✓] Update complete.\n")

    return True


def load_merged_domains():
    if not os.path.exists(MERGED_FILE):
        print("[!] Local merged feed not found. Triggering update...\n")
        ok = update_all_feeds()
        if not ok:
            print("[!] Could not update feeds. Exiting.")
            sys.exit(1)

    with open(MERGED_FILE, "r", encoding="utf-8") as f:
        return set(line.strip().lower() for line in f if line.strip())


def check_domain(domain: str, json_output: bool = False):
    bad_domains = load_merged_domains()
    domain = domain.lower().strip()

    is_malicious = domain in bad_domains

    if is_malicious:
        print(f"\033[91m[🚨] MALICIOUS DOMAIN BLOCKED: {domain}\033[0m")
    else:
        print(f"\033[92m[✓] CLEAN: {domain}\033[0m")

    result = {
        "domain": domain,
        "malicious": is_malicious,
        "sources": list(FEEDS.keys()) if is_malicious else [],
    }

    if json_output:
        with open("scan_result.json", "w", encoding="utf-8") as f:
            json.dump(result, f, indent=4)
        print("[+] JSON report saved as scan_result.json")

    return result


def print_usage():
    print("Usage:")
    print("  python dnsguardx.py update")
    print("  python dnsguardx.py <domain>")
    print("  python dnsguardx.py <domain> --json")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print_usage()
        sys.exit(0)

    if sys.argv[1].lower() == "update":
        update_all_feeds()
        sys.exit(0)

    domain_arg = sys.argv[1]
    json_flag = "--json" in sys.argv[2:]

    check_domain(domain_arg, json_flag)
