"""
OSINT Framework Configuration
Manages API keys, tool paths, and global settings.
"""

import os
import json
import shutil
from pathlib import Path

# ── Framework Paths ──────────────────────────────────────────────────────────
BASE_DIR = Path(__file__).resolve().parent.parent
REPORTS_DIR = BASE_DIR / "reports"
CONFIG_DIR = BASE_DIR / "config"
API_KEYS_FILE = CONFIG_DIR / "api_keys.json"

REPORTS_DIR.mkdir(parents=True, exist_ok=True)

# ── API Key Management ───────────────────────────────────────────────────────
DEFAULT_API_KEYS = {
    "virustotal": "",
    "shodan": "",
    "securitytrails": "",
    "ipinfo": "",
    "abuseipdb": "",
    "haveibeenpwned": "",
    "hunter_io": "",
    "numverify": "",
    "twilio_sid": "",
    "twilio_token": "",
    "twilio_caller_sid": "",    # Twilio Caller ID Lookup (paid add-on)
    "github": "",
    "truecaller": "",           # Truecaller auth token (from mobile app)
    "opencnam_sid": "",         # OpenCNAM Caller ID (US/CA numbers)
    "opencnam_token": "",
    "telnyx": "",               # Telnyx CallerID API
    "dehashed": "",             # DeHashed dark web/leak database API
    "intelx": "",               # Intelligence X dark web search API
    "leakcheck": "",            # LeakCheck breach data API (full records)
    "snusbase": "",             # Snusbase breach data API (full records)
}


def load_api_keys() -> dict:
    """Load API keys from file or environment variables."""
    keys = DEFAULT_API_KEYS.copy()

    # Load from file
    if API_KEYS_FILE.exists():
        try:
            with open(API_KEYS_FILE, "r") as f:
                file_keys = json.load(f)
            keys.update({k: v for k, v in file_keys.items() if v})
        except (json.JSONDecodeError, IOError):
            pass

    # Override with environment variables (higher priority)
    env_map = {
        "virustotal": "VT_API_KEY",
        "shodan": "SHODAN_API_KEY",
        "securitytrails": "ST_API_KEY",
        "ipinfo": "IPINFO_TOKEN",
        "abuseipdb": "ABUSEIPDB_KEY",
        "haveibeenpwned": "HIBP_API_KEY",
        "hunter_io": "HUNTER_API_KEY",
        "numverify": "NUMVERIFY_KEY",
        "twilio_sid": "TWILIO_SID",
        "twilio_token": "TWILIO_TOKEN",
        "twilio_caller_sid": "TWILIO_CALLER_SID",
        "github": "GITHUB_TOKEN",
        "truecaller": "TRUECALLER_TOKEN",
        "opencnam_sid": "OPENCNAM_SID",
        "opencnam_token": "OPENCNAM_TOKEN",
        "telnyx": "TELNYX_API_KEY",
        "dehashed": "DEHASHED_API_KEY",
        "intelx": "INTELX_API_KEY",
        "leakcheck": "LEAKCHECK_API_KEY",
        "snusbase": "SNUSBASE_API_KEY",
    }
    for key_name, env_var in env_map.items():
        env_val = os.environ.get(env_var, "")
        if env_val:
            keys[key_name] = env_val

    return keys


def save_api_keys(keys: dict):
    """Save API keys to config file."""
    try:
        with open(API_KEYS_FILE, "w") as f:
            json.dump(keys, f, indent=2)
    except IOError as e:
        print(f"[!] Failed to save API keys: {e}")


def has_api_key(key_name: str) -> bool:
    """Check if an API key is available."""
    keys = load_api_keys()
    return bool(keys.get(key_name, "").strip())


def get_api_key(key_name: str) -> str:
    """Get an API key value."""
    keys = load_api_keys()
    return keys.get(key_name, "").strip()


# ── Tool Availability Detection ──────────────────────────────────────────────
def check_tool(name: str) -> bool:
    """Check if a CLI tool is available on the system."""
    return shutil.which(name) is not None


def get_available_tools() -> dict:
    """Return availability status of all required OSINT tools."""
    tools = {
        # Domain
        "whois": check_tool("whois"),
        "dig": check_tool("dig"),
        "nslookup": check_tool("nslookup"),
        "host": check_tool("host"),
        "dnsenum": check_tool("dnsenum"),
        "dnsrecon": check_tool("dnsrecon"),
        "amass": check_tool("amass"),
        "whatweb": check_tool("whatweb"),
        "httpx": check_tool("httpx"),
        "sslscan": check_tool("sslscan"),
        "nmap": check_tool("nmap"),
        "nikto": check_tool("nikto"),
        # IP
        "geoiplookup": check_tool("geoiplookup"),
        "ipcalc": check_tool("ipcalc"),
        "traceroute": check_tool("traceroute"),
        "mtr": check_tool("mtr"),
        # Email
        "smtp-user-enum": check_tool("smtp-user-enum"),
        # Phone
        "phoneinfoga": check_tool("phoneinfoga"),
        # Social Media
        "sherlock": check_tool("sherlock"),
        "maigret": check_tool("maigret"),
        "holehe": check_tool("holehe"),
        # File/Metadata
        "exiftool": check_tool("exiftool"),
        "strings": check_tool("strings"),
        "binwalk": check_tool("binwalk"),
        "pdfinfo": check_tool("pdfinfo"),
        "mediainfo": check_tool("mediainfo"),
        # Curl for API calls
        "curl": check_tool("curl"),
    }
    return tools


# ── Timeouts ─────────────────────────────────────────────────────────────────
TOOL_TIMEOUT = 120          # seconds per tool execution
API_TIMEOUT = 30            # seconds per API call
NMAP_TIMEOUT = 300          # nmap gets extra time
DNS_ENUM_TIMEOUT = 180      # DNS enumeration timeout
