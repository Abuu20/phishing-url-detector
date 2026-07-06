#!/usr/bin/env python3
"""
Phishing URL Detector
Author: AbuBakar Issa Sabalah

A heuristic-based tool that analyzes a URL for common characteristics
of phishing links: IP-based hosts, suspicious keywords, excessive
subdomains, look-alike domains, URL shorteners, and more.

This is a HEURISTIC tool, not a guarantee. It assigns a risk score and
explains its reasoning so a human can make the final call.
"""

import re
import argparse
from urllib.parse import urlparse

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "secure", "account", "update", "confirm",
    "banking", "signin", "webscr", "password", "suspend", "urgent",
]

KNOWN_SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
]

COMMONLY_SPOOFED_BRANDS = [
    "paypal", "google", "facebook", "apple", "microsoft", "amazon",
    "netflix", "instagram", "whatsapp", "bank",
]


def is_ip_address(host: str) -> bool:
    pattern = r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$"
    return re.match(pattern, host) is not None


def analyze_url(url: str) -> dict:
    findings = []
    score = 0

    parsed = urlparse(url if "://" in url else f"http://{url}")
    host = parsed.netloc.lower()
    path = parsed.path.lower()
    full = url.lower()

    # 1. IP address instead of domain name
    if is_ip_address(host):
        findings.append("Host is a raw IP address instead of a domain name")
        score += 25

    # 2. URL shortener
    if any(shortener in host for shortener in KNOWN_SHORTENERS):
        findings.append("URL uses a known link-shortening service (hides real destination)")
        score += 15

    # 3. Suspicious keywords in path
    matched_kw = [kw for kw in SUSPICIOUS_KEYWORDS if kw in path or kw in host]
    if matched_kw:
        findings.append(f"Contains suspicious keyword(s): {', '.join(matched_kw)}")
        score += 10 * min(len(matched_kw), 3)

    # 4. Excessive subdomains
    subdomain_count = host.count(".")
    if subdomain_count >= 3:
        findings.append(f"Unusually high number of subdomains ({subdomain_count})")
        score += 15

    # 5. Brand name present but not as the actual registered domain
    for brand in COMMONLY_SPOOFED_BRANDS:
        if brand in host and not host.endswith(f"{brand}.com"):
            findings.append(f"Mentions brand '{brand}' but domain doesn't match its official domain")
            score += 20
            break

    # 6. '@' symbol trick (browser ignores everything before @)
    if "@" in full:
        findings.append("Contains '@' symbol, which can mask the true destination host")
        score += 20

    # 7. Hyphen-heavy domains (common in look-alike domains)
    if host.count("-") >= 2:
        findings.append("Domain contains multiple hyphens (common in spoofed domains)")
        score += 10

    # 8. No HTTPS
    if parsed.scheme == "http":
        findings.append("Uses HTTP instead of HTTPS (no encryption)")
        score += 10

    score = min(score, 100)

    if score >= 60:
        verdict = "HIGH RISK"
    elif score >= 30:
        verdict = "SUSPICIOUS"
    else:
        verdict = "LOW RISK"

    return {"url": url, "score": score, "verdict": verdict, "findings": findings}


def main():
    parser = argparse.ArgumentParser(description="Heuristic Phishing URL Detector")
    parser.add_argument("url", help="URL to analyze")
    args = parser.parse_args()

    result = analyze_url(args.url)

    print(f"\nURL:     {result['url']}")
    print(f"Score:   {result['score']}/100")
    print(f"Verdict: {result['verdict']}\n")

    if result["findings"]:
        print("Findings:")
        for f in result["findings"]:
            print(f"  - {f}")
    else:
        print("No suspicious indicators detected.")
    print()


if __name__ == "__main__":
    main()
