# OSINT Investigation Framework v2.0

**For Authorized Law Enforcement Use Only**

A modular, menu-driven OSINT investigation framework for Kali Linux that integrates native OSINT tools and optional API enrichment while maintaining strict accuracy, legality, and verification standards.

---

## Architecture

```
osint_framework/
├── osint.py                  # Main entry point (menu-driven)
├── setup.sh                  # Dependency installer
├── config/
│   ├── settings.py           # Configuration, API keys, tool detection
│   └── api_keys.json         # API key storage (auto-created)
├── modules/
│   ├── domain_osint.py       # Domain reconnaissance
│   ├── ip_osint.py           # IP address investigation
│   ├── email_osint.py        # Email intelligence
│   ├── phone_osint.py        # Phone number OSINT
│   ├── vehicle_osint.py      # Vehicle lookup (India)
│   ├── social_osint.py       # Username / social media
│   └── file_osint.py         # File metadata analysis
├── utils/
│   └── helpers.py            # Tool execution, formatting, validation
└── reports/                  # Auto-generated reports (TXT + JSON)
```

---

## Quick Start

```bash
# 1. Install dependencies
chmod +x setup.sh
sudo ./setup.sh

# 2. (Optional) Configure API keys
#    Edit config/api_keys.json or use the in-app configurator

# 3. Run
python3 osint.py
```

---

## Investigation Modules

| # | Module | Target | Tools Used |
|---|--------|--------|------------|
| 1 | Domain OSINT | Domains | whois, dig, host, dnsenum, dnsrecon, amass, crt.sh, whatweb, sslscan, nmap* |
| 2 | IP Address OSINT | IPv4 addresses | whois, dig, host, geoiplookup, ipcalc, traceroute, nmap* |
| 3 | Email OSINT | Email addresses | dig (MX/SPF/DMARC), whois, holehe, sherlock |
| 4 | Phone OSINT | Phone numbers | Country/carrier detection, PhoneInfoga, Google dorks |
| 5 | Vehicle OSINT | Indian reg. numbers | RTO decode, format analysis, Parivahan references |
| 6 | Social Media OSINT | Usernames | sherlock, maigret, GitHub API, platform checks |
| 7 | File/Metadata OSINT | Any file | exiftool, strings, binwalk, pdfinfo, mediainfo |

*Active tools require explicit user confirmation

---

## API Enrichment (Optional)

All APIs are **optional**. The framework auto-detects available keys and falls back to non-API methods when keys are missing.

| API | Purpose | Config Key |
|-----|---------|------------|
| VirusTotal | Domain/URL reputation | `virustotal` |
| Shodan | IP/service intelligence | `shodan` |
| IPInfo | IP geolocation | `ipinfo` |
| AbuseIPDB | Abuse reports | `abuseipdb` |
| HaveIBeenPwned | Breach checking | `haveibeenpwned` |
| Hunter.io | Email verification | `hunter_io` |
| NumVerify | Phone validation | `numverify` |
| Twilio | Phone carrier lookup | `twilio_sid` + `twilio_token` |
| GitHub | Profile enrichment | `github` |

Configure via: `python3 osint.py` → Option 9, or edit `config/api_keys.json`, or set environment variables.

---

## Output Format

Every investigation produces a standardized 5-section report:

1. **Tool Execution Summary** — Which tools ran, which failed
2. **Raw Tool Output** — Full unmodified output from each tool
3. **Parsed & Verified Data** — Structured, human-readable intelligence
4. **Cross-Verification Status** — Consistency checks across sources
5. **Limitations & Notes** — What couldn't be verified and why

Reports are saved as both `.txt` and `.json` in the `reports/` directory.

---

## Safety & Legal Compliance

- **Passive-first methodology**: Active scanning requires explicit user confirmation
- **No data fabrication**: If data is unavailable, it's labeled — never invented
- **No illegal access**: No inbox access, password recovery abuse, SIM operations
- **Input sanitization**: All inputs are sanitized against command injection
- **Cross-verification**: Multi-source validation with conflict reporting
- **Vehicle data restrictions**: Indian vehicle module respects IT Act & MoRTH regulations

---

## Environment Variables

Alternative to `api_keys.json`:

```bash
export VT_API_KEY="your_key"
export SHODAN_API_KEY="your_key"
export IPINFO_TOKEN="your_key"
export ABUSEIPDB_KEY="your_key"
export HIBP_API_KEY="your_key"
export HUNTER_API_KEY="your_key"
export NUMVERIFY_KEY="your_key"
export TWILIO_SID="your_sid"
export TWILIO_TOKEN="your_token"
export GITHUB_TOKEN="your_token"
```

Environment variables take priority over the config file.
