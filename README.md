# Phishing URL Detector

A heuristic-based Python tool that scores URLs for common phishing
indicators — IP-based hosts, brand impersonation, suspicious keywords,
URL shorteners, look-alike domains, and more.

## Features
- Weighted risk scoring (0-100) with a clear verdict
- Explains *why* a URL was flagged, not just a yes/no
- No external API calls — works fully offline
- Easily extensible rule set

## Usage
```bash
python3 phishing_detector.py "http://paypal-secure-login.verify-account.com"
```

Example output:
```
URL:     http://paypal-secure-login.verify-account.com
Score:   75/100
Verdict: HIGH RISK

Findings:
  - Contains suspicious keyword(s): login, verify, secure
  - Mentions brand 'paypal' but domain doesn't match its official domain
  - Domain contains multiple hyphens (common in spoofed domains)
  - Uses HTTP instead of HTTPS (no encryption)
```

## Requirements
- Python 3.8+, standard library only

## Disclaimer
This is a heuristic aid, not a definitive phishing classifier. Always
verify suspicious links through official channels before entering
credentials.

## Author
AbuBakar Issa Sabalah — Cybersecurity Analyst
