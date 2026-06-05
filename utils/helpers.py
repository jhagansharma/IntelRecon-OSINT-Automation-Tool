"""
Utility functions for tool execution, output formatting, and reporting.
"""

import subprocess
import json
import re
import os
import logging
import urllib.request
import urllib.error
import urllib.parse
from datetime import datetime
from pathlib import Path
from config.settings import REPORTS_DIR, TOOL_TIMEOUT, API_TIMEOUT


# ═══════════════════════════════════════════════════════════════════════════════
# LOGGING SETUP
# ═══════════════════════════════════════════════════════════════════════════════

LOGS_DIR = Path(__file__).resolve().parent.parent / "logs"
LOGS_DIR.mkdir(parents=True, exist_ok=True)

logger = logging.getLogger("osint_framework")
logger.setLevel(logging.DEBUG)

# File handler — logs everything to file
_log_file = LOGS_DIR / f"osint_{datetime.now().strftime('%Y%m%d')}.log"
_file_handler = logging.FileHandler(_log_file, encoding="utf-8")
_file_handler.setLevel(logging.DEBUG)
_file_handler.setFormatter(logging.Formatter(
    "%(asctime)s [%(levelname)-8s] %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
))
logger.addHandler(_file_handler)

# Avoid adding duplicate handlers if module is reloaded
if not any(isinstance(h, logging.StreamHandler) and not isinstance(h, logging.FileHandler) for h in logger.handlers):
    _console_handler = logging.StreamHandler()
    _console_handler.setLevel(logging.WARNING)
    _console_handler.setFormatter(logging.Formatter("[%(levelname)s] %(message)s"))
    logger.addHandler(_console_handler)


# ═══════════════════════════════════════════════════════════════════════════════
# ANSI COLOR SYSTEM
# ═══════════════════════════════════════════════════════════════════════════════

class C:
    """ANSI color codes. Auto-disables if not a TTY or NO_COLOR is set."""
    ENABLED = os.isatty(1) and not os.environ.get("NO_COLOR")

    RESET   = "\033[0m"   if ENABLED else ""
    BOLD    = "\033[1m"   if ENABLED else ""
    DIM     = "\033[2m"   if ENABLED else ""
    RED     = "\033[91m"  if ENABLED else ""
    GREEN   = "\033[92m"  if ENABLED else ""
    YELLOW  = "\033[93m"  if ENABLED else ""
    BLUE    = "\033[94m"  if ENABLED else ""
    MAGENTA = "\033[95m"  if ENABLED else ""
    CYAN    = "\033[96m"  if ENABLED else ""
    WHITE   = "\033[97m"  if ENABLED else ""
    # Backgrounds
    BG_RED    = "\033[41m"  if ENABLED else ""
    BG_GREEN  = "\033[42m"  if ENABLED else ""
    BG_YELLOW = "\033[43m"  if ENABLED else ""
    BG_BLUE   = "\033[44m"  if ENABLED else ""


def strip_ansi(text: str) -> str:
    """Remove ANSI escape codes (for file output)."""
    return re.sub(r'\033\[[0-9;]*m', '', text)


# ═══════════════════════════════════════════════════════════════════════════════
# PROGRESS DISPLAY
# ═══════════════════════════════════════════════════════════════════════════════

def print_status(tool_name: str, status: str = "running"):
    """Print colored status line during tool execution."""
    icons = {
        "running": f"  {C.CYAN}▶{C.RESET} Running {C.BOLD}{tool_name}{C.RESET}...",
        "ok":      f"  {C.GREEN}✔{C.RESET} {tool_name} {C.DIM}completed{C.RESET}",
        "fail":    f"  {C.RED}✖{C.RESET} {tool_name} {C.RED}failed{C.RESET}",
        "skip":    f"  {C.YELLOW}⊘{C.RESET} {tool_name} {C.YELLOW}skipped{C.RESET}",
        "api":     f"  {C.MAGENTA}⚡{C.RESET} Querying {C.BOLD}{tool_name}{C.RESET} API...",
    }
    print(icons.get(status, f"  ? {tool_name}"))


# ═══════════════════════════════════════════════════════════════════════════════
# TOOL EXECUTION
# ═══════════════════════════════════════════════════════════════════════════════

class ToolResult:
    """Stores the result of a tool execution."""
    def __init__(self, tool_name: str, success: bool, stdout: str = "",
                 stderr: str = "", return_code: int = -1, error_msg: str = ""):
        self.tool_name = tool_name
        self.success = success
        self.stdout = stdout.strip()
        self.stderr = stderr.strip()
        self.return_code = return_code
        self.error_msg = error_msg

    @property
    def output(self) -> str:
        parts = []
        if self.stdout:
            parts.append(self.stdout)
        if self.stderr and not self.success:
            parts.append(f"[STDERR] {self.stderr}")
        return "\n".join(parts) if parts else "(no output)"


def run_tool(cmd: list, timeout: int = TOOL_TIMEOUT, tool_name: str = None) -> ToolResult:
    """Execute a CLI tool and capture output."""
    name = tool_name or cmd[0]
    print_status(name, "running")
    logger.info(f"Running tool: {name} | cmd: {' '.join(cmd)}")
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout,
            env={**os.environ, "LANG": "C.UTF-8"}
        )
        success = proc.returncode == 0
        print_status(name, "ok" if success else "fail")
        if success:
            logger.info(f"Tool {name} completed successfully (rc={proc.returncode})")
        else:
            logger.warning(f"Tool {name} failed (rc={proc.returncode}): {proc.stderr[:200]}")
        return ToolResult(name, success, proc.stdout, proc.stderr, proc.returncode)
    except subprocess.TimeoutExpired:
        print_status(name, "fail")
        logger.error(f"Tool {name} timed out after {timeout}s")
        return ToolResult(name, False, error_msg=f"Timed out after {timeout}s")
    except FileNotFoundError:
        print_status(name, "fail")
        logger.error(f"Tool {name} not found on system")
        return ToolResult(name, False, error_msg="Tool not found on system")
    except Exception as e:
        print_status(name, "fail")
        logger.error(f"Tool {name} unexpected error: {e}")
        return ToolResult(name, False, error_msg=str(e))


def api_request(url: str, headers: dict = None, timeout: int = API_TIMEOUT,
                method: str = "GET", data: bytes = None) -> dict:
    """Make an HTTP API request."""
    # Redact API keys from URL for logging
    _safe_url = re.sub(r'(key|token|apikey|api_key)=[^&]+', r'\1=***', url, flags=re.IGNORECASE)
    logger.info(f"API request: {method} {_safe_url}")
    try:
        req = urllib.request.Request(url, headers=headers or {}, method=method, data=data)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(body)
            except json.JSONDecodeError:
                parsed = body
            logger.info(f"API request successful: {method} {_safe_url} (status {resp.status})")
            return {"success": True, "data": parsed, "status": resp.status}
    except urllib.error.HTTPError as e:
        body = ""
        try:
            body = e.read().decode("utf-8", errors="replace")
        except Exception:
            pass
        logger.warning(f"API HTTP error: {method} {_safe_url} → {e.code} {e.reason}")
        return {"success": False, "error": f"HTTP {e.code}: {e.reason}", "body": body, "status": e.code}
    except urllib.error.URLError as e:
        logger.error(f"API connection error: {method} {_safe_url} → {e.reason}")
        return {"success": False, "error": f"Connection error: {e.reason}"}
    except Exception as e:
        logger.error(f"API unexpected error: {method} {_safe_url} → {e}")
        return {"success": False, "error": str(e)}


# ═══════════════════════════════════════════════════════════════════════════════
# OUTPUT FORMATTING (COLORED)
# ═══════════════════════════════════════════════════════════════════════════════

SEP_CHAR  = "═"
THIN_CHAR = "─"
SEPARATOR = SEP_CHAR * 62
THIN_SEP  = THIN_CHAR * 62


def format_header(target_type: str, target_value: str, mode: str = "Passive") -> str:
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    return f"""
{C.CYAN}{SEPARATOR}{C.RESET}
  {C.BOLD}{C.WHITE}TARGET INFORMATION{C.RESET}
{C.CYAN}{SEPARATOR}{C.RESET}
  {C.DIM}Target Type{C.RESET}   : {C.BOLD}{target_type}{C.RESET}
  {C.DIM}Target Value{C.RESET}  : {C.BOLD}{C.GREEN}{target_value}{C.RESET}
  {C.DIM}Timestamp{C.RESET}     : {ts}
  {C.DIM}Mode{C.RESET}          : {C.YELLOW}{mode}{C.RESET}
{C.CYAN}{SEPARATOR}{C.RESET}
"""


def format_execution_summary(results: list) -> str:
    succeeded = sum(1 for r in results if r.success)
    failed = len(results) - succeeded
    lines = [
        f"\n{C.BOLD}{C.BLUE}[1] TOOL EXECUTION SUMMARY{C.RESET}",
        f"{C.DIM}{THIN_SEP}{C.RESET}",
    ]
    for r in results:
        if r.success:
            lines.append(f"  {C.GREEN}✔{C.RESET} {r.tool_name}")
        else:
            extra = f"  {C.DIM}({r.error_msg}){C.RESET}" if r.error_msg else ""
            lines.append(f"  {C.RED}✖{C.RESET} {C.DIM}{r.tool_name}{C.RESET}{extra}")
    lines.append(f"{C.DIM}{THIN_SEP}{C.RESET}")
    lines.append(f"  {C.GREEN}● {succeeded} passed{C.RESET}  {C.RED}● {failed} failed{C.RESET}  {C.DIM}● {len(results)} total{C.RESET}")
    lines.append(f"{C.DIM}{THIN_SEP}{C.RESET}")
    return "\n".join(lines)


def format_raw_output(results: list) -> str:
    lines = [
        f"\n{C.BOLD}{C.BLUE}[2] RAW TOOL OUTPUT{C.RESET}",
        f"{C.DIM}{THIN_SEP}{C.RESET}",
    ]
    for r in results:
        lines.append(f"\n{C.BOLD}{C.YELLOW}┌── {r.tool_name.upper()} ──{C.RESET}")
        if r.success:
            output = r.stdout if r.stdout else f"{C.DIM}(no output){C.RESET}"
            lines.append(output)
        else:
            lines.append(f"{C.RED}[FAILED]{C.RESET} {r.error_msg or r.stderr or 'Unknown error'}")
        lines.append("")
    lines.append(f"{C.DIM}{THIN_SEP}{C.RESET}")
    return "\n".join(lines)


def format_parsed_data(data: dict) -> str:
    lines = [
        f"\n{C.BOLD}{C.BLUE}[3] PARSED & VERIFIED DATA{C.RESET}",
        f"{C.DIM}{THIN_SEP}{C.RESET}",
    ]
    for key, value in data.items():
        if isinstance(value, list):
            lines.append(f"  {C.BOLD}{C.CYAN}{key}{C.RESET}:")
            for item in value:
                lines.append(f"    {C.DIM}•{C.RESET} {item}")
        elif isinstance(value, dict):
            lines.append(f"  {C.BOLD}{C.CYAN}{key}{C.RESET}:")
            for k2, v2 in value.items():
                lines.append(f"    {C.MAGENTA}{k2:20s}{C.RESET}: {v2}")
        else:
            lines.append(f"  {C.BOLD}{key:24s}{C.RESET}: {value}")
    lines.append(f"{C.DIM}{THIN_SEP}{C.RESET}")
    return "\n".join(lines)


def format_verification(checks: list) -> str:
    colors = {"✔": C.GREEN, "⚠": C.YELLOW, "✖": C.RED}
    lines = [
        f"\n{C.BOLD}{C.BLUE}[4] CROSS-VERIFICATION STATUS{C.RESET}",
        f"{C.DIM}{THIN_SEP}{C.RESET}",
    ]
    for icon, msg in checks:
        c = colors.get(icon, "")
        lines.append(f"  {c}{icon}{C.RESET} {msg}")
    lines.append(f"{C.DIM}{THIN_SEP}{C.RESET}")
    return "\n".join(lines)


def format_limitations(notes: list) -> str:
    lines = [
        f"\n{C.BOLD}{C.BLUE}[5] LIMITATIONS & NOTES{C.RESET}",
        f"{C.DIM}{THIN_SEP}{C.RESET}",
    ]
    for note in notes:
        lines.append(f"  {C.YELLOW}•{C.RESET} {note}")
    lines.append(f"{C.DIM}{THIN_SEP}{C.RESET}")
    return "\n".join(lines)


def format_footer() -> str:
    return f"\n{C.CYAN}{SEPARATOR}{C.RESET}\n  {C.BOLD}END OF REPORT{C.RESET}\n{C.CYAN}{SEPARATOR}{C.RESET}\n"


def build_full_report(header, summary, raw, parsed, verification, limitations):
    return header + summary + raw + parsed + verification + limitations + format_footer()


# ═══════════════════════════════════════════════════════════════════════════════
# REPORT SAVING
# ═══════════════════════════════════════════════════════════════════════════════

def save_report(report_text: str, target_type: str, target_value: str) -> str:
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_val = re.sub(r'[^\w\-.]', '_', target_value)
    txt_path = REPORTS_DIR / f"{target_type}_{safe_val}_{ts}.txt"
    with open(txt_path, "w", encoding="utf-8") as f:
        f.write(strip_ansi(report_text))
    return str(txt_path)


def save_json_report(data: dict, target_type: str, target_value: str) -> str:
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_val = re.sub(r'[^\w\-.]', '_', target_value)
    json_path = REPORTS_DIR / f"{target_type}_{safe_val}_{ts}.json"
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, default=str)
    return str(json_path)


# ═══════════════════════════════════════════════════════════════════════════════
# VALIDATION HELPERS
# ═══════════════════════════════════════════════════════════════════════════════

def is_valid_domain(domain: str) -> bool:
    return bool(re.match(r'^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,}$', domain))

def is_valid_ip(ip: str) -> bool:
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except ValueError:
        return False

def is_valid_email(email: str) -> bool:
    return bool(re.match(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', email))

def is_valid_phone(phone: str) -> bool:
    cleaned = re.sub(r'[\s\-\(\)]', '', phone)
    return bool(re.match(r'^\+?\d{7,15}$', cleaned))

def is_valid_username(username: str) -> tuple:
    """Returns (is_valid, cleaned, warnings_list)."""
    warnings = []
    cleaned = username.strip()
    if not cleaned or len(cleaned) < 2:
        return False, cleaned, ["Username too short (min 2 chars)"]
    if len(cleaned) > 64:
        return False, cleaned, ["Username too long (max 64)"]
    if ' ' in cleaned:
        alts = [cleaned.replace(' ', ''), cleaned.replace(' ', '_'),
                cleaned.replace(' ', '.'), cleaned.replace(' ', '-')]
        warnings.append(
            f"Input contains spaces — looks like a real name, not a username. "
            f"Most platforms don't allow spaces.\n"
            f"    Suggested usernames: {', '.join(alts)}"
        )
    return True, cleaned, warnings

def sanitize_input(value: str) -> str:
    return re.sub(r'[;&|`$\(\)\{\}\[\]<>!\\]', '', value).strip()

def url_encode_username(username: str) -> str:
    return urllib.parse.quote(username, safe='')


# ═══════════════════════════════════════════════════════════════════════════════
# COUNTRY NORMALIZATION
# ═══════════════════════════════════════════════════════════════════════════════

_COUNTRY_MAP = {
    "INDIA": "IN", "INDIA (REPUBLIC OF)": "IN",
    "UNITED STATES": "US", "UNITED STATES OF AMERICA": "US", "USA": "US",
    "UNITED KINGDOM": "GB", "UK": "GB",
    "GERMANY": "DE", "DEUTSCHLAND": "DE",
    "FRANCE": "FR", "JAPAN": "JP", "CHINA": "CN",
    "AUSTRALIA": "AU", "CANADA": "CA", "BRAZIL": "BR",
    "RUSSIA": "RU", "ICELAND": "IS", "SOUTH KOREA": "KR",
    "PAKISTAN": "PK", "BANGLADESH": "BD", "SRI LANKA": "LK",
}

def normalize_country(raw: str) -> str:
    """Normalize country string to 2-letter ISO code for comparison."""
    if not raw:
        return ""
    cleaned = raw.strip().upper()
    if len(cleaned) == 2 and cleaned.isalpha():
        return cleaned
    return _COUNTRY_MAP.get(cleaned, cleaned)
