"""
Email OSINT Module — Passive, legal methods only.
"""

import re
import json
from config.settings import check_tool, has_api_key, get_api_key, TOOL_TIMEOUT
from utils.helpers import (
    run_tool, api_request, ToolResult, C, print_status,
    format_header, format_execution_summary, format_raw_output,
    format_parsed_data, format_verification, format_limitations,
    build_full_report, save_report, save_json_report,
    is_valid_email, sanitize_input
)


def investigate(email: str) -> str:
    email = sanitize_input(email).strip().lower()
    if not is_valid_email(email):
        return f"{C.RED}[!] Invalid email format: {email}{C.RESET}"

    local_part, domain = email.split("@", 1)
    results, parsed, verifications, limitations = [], {}, [], []

    print(f"\n{C.BOLD}{C.CYAN}[*] Starting Email OSINT for: {C.GREEN}{email}{C.RESET}")
    print(f"{C.DIM}    Mode: Passive (Legal Only){C.RESET}\n")

    parsed["Email Address"] = email
    parsed["Local Part"] = local_part
    parsed["Domain"] = domain
    parsed["Syntax Valid"] = "Yes"
    results.append(ToolResult("syntax-check", True, stdout=f"Email syntax valid: {email}"))

    # ── MX RECORDS ───────────────────────────────────────────────────
    if check_tool("dig"):
        r = run_tool(["dig", domain, "MX", "+short"], tool_name="dig-MX")
        results.append(r)
        if r.success and r.stdout.strip():
            mx_records = [mx.strip() for mx in r.stdout.strip().split('\n') if mx.strip()]
            parsed["MX Records"] = mx_records
            provider = _detect_mail_provider(mx_records)
            if provider:
                parsed["Mail Provider"] = provider

        # SPF
        r_spf = run_tool(["dig", domain, "TXT", "+short"], tool_name="dig-SPF")
        results.append(r_spf)
        if r_spf.success:
            spf = [l for l in r_spf.stdout.split('\n') if 'spf' in l.lower()]
            if spf:
                parsed["SPF Record"] = spf[0].strip('"')

        # DMARC
        r_dmarc = run_tool(["dig", f"_dmarc.{domain}", "TXT", "+short"], tool_name="dig-DMARC")
        results.append(r_dmarc)
        if r_dmarc.success and r_dmarc.stdout.strip():
            dmarc = [l for l in r_dmarc.stdout.split('\n') if 'dmarc' in l.lower()]
            if dmarc:
                parsed["DMARC Record"] = dmarc[0].strip('"')
    else:
        results.append(ToolResult("dig-MX", False, error_msg="dig not installed"))

    # ── DOMAIN WHOIS ─────────────────────────────────────────────────
    if check_tool("whois"):
        r = run_tool(["whois", domain], tool_name="whois-domain")
        results.append(r)
        if r.success:
            org = re.search(r'Registrant Organi[sz]ation:\s*(.+)', r.stdout, re.IGNORECASE)
            if org:
                parsed["Domain Owner (WHOIS)"] = org.group(1).strip()
            creation = re.search(r'Creation Date:\s*(.+)', r.stdout, re.IGNORECASE)
            if creation:
                parsed["Domain Created"] = creation.group(1).strip()
    else:
        results.append(ToolResult("whois-domain", False, error_msg="Not installed"))

    # ── HOLEHE ───────────────────────────────────────────────────────
    if check_tool("holehe"):
        r = run_tool(["holehe", email, "--no-color"], timeout=90, tool_name="holehe")
        results.append(r)
        if r.success and r.stdout.strip():
            found = [re.sub(r'\[.\]\s*', '', l).strip()
                     for l in r.stdout.split('\n') if '[+]' in l or 'exists' in l.lower()]
            if found:
                parsed["Registered Services (holehe)"] = found
    else:
        results.append(ToolResult("holehe", False, error_msg="Not installed"))
        limitations.append("holehe not available — social registration check skipped")

    # ── SHERLOCK (username reuse) ────────────────────────────────────
    if check_tool("sherlock"):
        r = run_tool(["sherlock", local_part, "--print-found", "--no-color"],
                     timeout=120, tool_name="sherlock-username")
        results.append(r)
        if r.success and r.stdout.strip():
            profiles = [l.strip() for l in r.stdout.strip().split('\n') if 'http' in l]
            if profiles:
                parsed["Username Reuse (sherlock)"] = profiles[:20]
    else:
        results.append(ToolResult("sherlock-username", False, error_msg="Not installed"))
        limitations.append("sherlock not available — username reuse check skipped")

    # ── HIBP API ─────────────────────────────────────────────────────
    if has_api_key("haveibeenpwned"):
        print_status("HaveIBeenPwned", "api")
        hibp = _query_hibp(email)
        results.append(hibp)
        if hibp.success:
            try:
                breaches = json.loads(hibp.stdout)
                if isinstance(breaches, list) and breaches:
                    names = [b.get("Name", "Unknown") for b in breaches]
                    parsed["Known Breaches (HIBP)"] = names
                    parsed["Breach Count"] = str(len(names))
                else:
                    parsed["Known Breaches (HIBP)"] = "None found"
                print_status("HaveIBeenPwned", "ok")
            except (json.JSONDecodeError, TypeError):
                print_status("HaveIBeenPwned", "fail")
    else:
        results.append(ToolResult("hibp-api", False, error_msg="API key not configured"))
        limitations.append("HaveIBeenPwned enrichment skipped (no API key)")

    # ── HUNTER.IO API ────────────────────────────────────────────────
    if has_api_key("hunter_io"):
        print_status("Hunter.io", "api")
        hunter = _query_hunter(email)
        results.append(hunter)
        if hunter.success:
            try:
                d = json.loads(hunter.stdout).get("data", {})
                parsed["Hunter.io"] = {
                    "Score": str(d.get("score", "N/A")),
                    "Result": d.get("result", "N/A"),
                    "Disposable": str(d.get("disposable", "N/A")),
                    "Webmail": str(d.get("webmail", "N/A")),
                }
                print_status("Hunter.io", "ok")
            except (json.JSONDecodeError, TypeError):
                print_status("Hunter.io", "fail")
    else:
        results.append(ToolResult("hunter-api", False, error_msg="API key not configured"))
        limitations.append("Hunter.io enrichment skipped (no API key)")

    # ── VERIFICATION ─────────────────────────────────────────────────
    if parsed.get("MX Records"):
        verifications.append(("✔", "MX records confirmed — domain accepts email"))
    else:
        verifications.append(("⚠", "No MX records — domain may not accept email"))
    if parsed.get("SPF Record"):
        verifications.append(("✔", "SPF record present"))
    if parsed.get("DMARC Record"):
        verifications.append(("✔", "DMARC record present"))
    if parsed.get("Registered Services (holehe)"):
        verifications.append(("✔", "Email linked to online services via holehe"))
    if parsed.get("Known Breaches (HIBP)") and parsed["Known Breaches (HIBP)"] != "None found":
        verifications.append(("⚠", "Email found in known data breaches"))

    limitations.extend([
        "STRICTLY PASSIVE: No inbox access, password recovery, or token extraction attempted",
        "Email owner identity NOT guessed or fabricated",
    ])

    # ── BUILD REPORT ─────────────────────────────────────────────────
    header = format_header("Email", email, "Passive (Legal Only)")
    summary = format_execution_summary(results)
    raw = format_raw_output(results)
    parsed_fmt = format_parsed_data(parsed)
    verify_fmt = format_verification(verifications)
    limit_fmt = format_limitations(limitations)
    report = build_full_report(header, summary, raw, parsed_fmt, verify_fmt, limit_fmt)

    txt_path = save_report(report, "email", email)
    json_path = save_json_report({
        "target_type": "email", "target": email, "parsed_data": parsed,
        "tool_results": [{"tool": r.tool_name, "success": r.success, "error": r.error_msg} for r in results],
        "verifications": [{"icon": i, "msg": m} for i, m in verifications],
        "limitations": limitations,
    }, "email", email)

    print(f"\n  {C.GREEN}[+]{C.RESET} Report saved: {C.BOLD}{txt_path}{C.RESET}")
    print(f"  {C.GREEN}[+]{C.RESET} JSON saved:   {C.BOLD}{json_path}{C.RESET}")
    return report


def _detect_mail_provider(mx_records: list) -> str:
    combined = " ".join(mx_records).lower()
    for kw, name in [("google", "Google Workspace / Gmail"), ("outlook", "Microsoft 365"),
                      ("yahoodns", "Yahoo Mail"), ("protonmail", "ProtonMail"),
                      ("zoho", "Zoho Mail"), ("pphosted", "Proofpoint")]:
        if kw in combined:
            return name
    return ""

def _query_hibp(email: str) -> ToolResult:
    key = get_api_key("haveibeenpwned")
    url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}?truncateResponse=false"
    resp = api_request(url, headers={"hibp-api-key": key, "User-Agent": "OSINT-Framework"})
    if resp["success"]:
        return ToolResult("hibp-api", True, stdout=json.dumps(resp["data"]))
    elif "404" in str(resp.get("error", "")):
        return ToolResult("hibp-api", True, stdout="[]")
    return ToolResult("hibp-api", False, error_msg=resp.get("error", "Failed"))

def _query_hunter(email: str) -> ToolResult:
    key = get_api_key("hunter_io")
    url = f"https://api.hunter.io/v2/email-verifier?email={email}&api_key={key}"
    resp = api_request(url)
    if resp["success"]:
        return ToolResult("hunter-api", True, stdout=json.dumps(resp["data"]))
    return ToolResult("hunter-api", False, error_msg=resp.get("error", "Failed"))
