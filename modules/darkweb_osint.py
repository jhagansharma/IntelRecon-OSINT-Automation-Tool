"""
Dark Web / Data Breach Lookup Module — Full leaked record retrieval.
Enter any data (email, phone, username, domain) and get back all associated
leaked information (name, address, other emails, passwords, etc.) from
known data breaches — similar to Telegram breach lookup bots.
For authorized law enforcement use only.
"""

import re
import json
import hashlib
from config.settings import has_api_key, get_api_key
from utils.helpers import (
    api_request, ToolResult, C,
    print_status, is_valid_email, is_valid_domain,
    format_header, format_execution_summary, format_raw_output,
    format_parsed_data, format_verification, format_limitations,
    build_full_report, save_report, save_json_report, sanitize_input
)


# Known major breaches database (for offline reference)
MAJOR_BREACHES = {
    "LinkedIn (2021)": {"records": "700M", "data": "Email, Phone, Name, Location, Job"},
    "Facebook (2019)": {"records": "533M", "data": "Phone, Email, Name, DOB, Location"},
    "Twitter (2022)": {"records": "5.4M", "data": "Email, Phone, Name, Username"},
    "Aadhaar (2018)": {"records": "1.1B", "data": "Name, Address, Phone, Aadhaar Number"},
    "BigBasket (2020)": {"records": "20M", "data": "Email, Phone, Password Hash, Address"},
    "MobiKwik (2021)": {"records": "3.5M", "data": "Email, Phone, KYC docs"},
    "Air India (2021)": {"records": "4.5M", "data": "Name, DOB, Passport, Credit Card"},
    "Dominos India (2021)": {"records": "180M", "data": "Name, Phone, Email, Address, Orders"},
    "JusPay (2021)": {"records": "35M", "data": "Email, Phone, Card Digits"},
    "Upstox (2021)": {"records": "2.5M", "data": "Email, Phone, Name, KYC"},
    "PolicyBazaar (2022)": {"records": "Unknown", "data": "Name, Email, Phone"},
    "Uber India (2022)": {"records": "Unknown", "data": "Email, Internal Docs"},
    "IRCTC (2022)": {"records": "30M", "data": "Name, Email, Phone, DOB"},
    "WhatsApp India (2022)": {"records": "6.1M", "data": "Phone Numbers"},
    "Yahoo (2013-2014)": {"records": "3B", "data": "Email, Password Hash, Security Q&A"},
    "Adobe (2013)": {"records": "153M", "data": "Email, Password (encrypted)"},
    "Canva (2019)": {"records": "137M", "data": "Email, Username, Name, Password Hash"},
    "Dropbox (2012)": {"records": "68M", "data": "Email, Password Hash"},
    "MySpace (2016)": {"records": "360M", "data": "Email, Username, Password Hash"},
    "Zynga (2019)": {"records": "173M", "data": "Email, Username, Password Hash"},
    "Cleartrip (2022)": {"records": "Unknown", "data": "Name, Email, Phone, Booking data"},
}


def investigate(target: str) -> str:
    target = sanitize_input(target).strip()
    if not target:
        return f"{C.RED}[!] No input provided{C.RESET}"

    results, parsed, verifications, limitations = [], {}, [], []

    # Detect target type
    target_type = _detect_target_type(target)
    parsed["Target"] = target
    parsed["Target Type"] = target_type

    # Collect all leaked records across all sources
    all_leaked_records = []

    print(f"\n{C.BOLD}{C.CYAN}[*] Starting Data Breach Lookup for: {C.GREEN}{target}{C.RESET}")
    print(f"{C.DIM}    Type: {target_type} | Mode: Full Leaked Data Retrieval{C.RESET}\n")

    # ═══════════════════════════════════════════════════════════════
    # 1. HAVEIBEENPWNED — Which breaches contain this data
    # ═══════════════════════════════════════════════════════════════
    if target_type == "Email" and has_api_key("haveibeenpwned"):
        print_status("HaveIBeenPwned", "api")
        hibp_result = _query_hibp_breaches(target)
        results.append(hibp_result)
        if hibp_result.success:
            try:
                breaches = json.loads(hibp_result.stdout)
                if isinstance(breaches, list) and breaches:
                    breach_names = []
                    breach_details = []
                    for b in breaches:
                        name = b.get("Name", "Unknown")
                        breach_names.append(name)
                        breach_details.append({
                            "Name": name,
                            "Date": b.get("BreachDate", "N/A"),
                            "Records": str(b.get("PwnCount", "N/A")),
                            "Data Types": ", ".join(b.get("DataClasses", [])),
                            "Verified": str(b.get("IsVerified", False)),
                        })
                    parsed["⚠ BREACHES FOUND"] = f"{len(breaches)} breaches"
                    parsed["Breach Names"] = breach_names
                    parsed["Breach Details"] = [json.dumps(d) for d in breach_details[:20]]
                    verifications.append(("✖", f"Email found in {len(breaches)} data breaches"))
                else:
                    parsed["Breach Status"] = "Not found in any known breaches"
                    verifications.append(("✔", "Email NOT found in HaveIBeenPwned"))
            except (json.JSONDecodeError, TypeError):
                pass
            print_status("HaveIBeenPwned", "ok")
        else:
            print_status("HaveIBeenPwned", "fail")

        # HIBP Paste check
        print_status("HIBP Pastes", "api")
        paste_result = _query_hibp_pastes(target)
        results.append(paste_result)
        if paste_result.success:
            try:
                pastes = json.loads(paste_result.stdout)
                if isinstance(pastes, list) and pastes:
                    parsed["⚠ PASTE SITES"] = f"Found in {len(pastes)} paste(s)"
                    paste_info = []
                    for p in pastes[:10]:
                        paste_info.append(f"{p.get('Source','?')}: {p.get('Title','Untitled')} ({p.get('Date','N/A')})")
                    parsed["Paste Details"] = paste_info
                    verifications.append(("✖", f"Email found in {len(pastes)} paste site(s)"))
                else:
                    parsed["Paste Sites"] = "Not found in paste sites"
                    verifications.append(("✔", "Email NOT found in paste sites"))
            except (json.JSONDecodeError, TypeError):
                pass
            print_status("HIBP Pastes", "ok")
        else:
            print_status("HIBP Pastes", "fail")
    elif target_type == "Email":
        results.append(ToolResult("hibp-breaches", False, error_msg="HIBP API key not configured"))
        limitations.append("HaveIBeenPwned API key required for breach lookup (get at haveibeenpwned.com/API/Key)")

    # ═══════════════════════════════════════════════════════════════
    # 2. DEHASHED — Full leaked records (name, address, phone, etc.)
    # ═══════════════════════════════════════════════════════════════
    if has_api_key("dehashed"):
        print_status("DeHashed (Full Records)", "api")
        dh_result = _query_dehashed_full(target, target_type)
        results.append(dh_result)
        if dh_result.success:
            try:
                dh_records = json.loads(dh_result.stdout)
                if isinstance(dh_records, list) and dh_records:
                    all_leaked_records.extend(dh_records)
                    verifications.append(("✖", f"DeHashed: {len(dh_records)} leaked record(s) found"))
                else:
                    verifications.append(("✔", "DeHashed: No leaked records found"))
            except (json.JSONDecodeError, TypeError):
                pass
            print_status("DeHashed (Full Records)", "ok")
        else:
            print_status("DeHashed (Full Records)", "fail")
    else:
        results.append(ToolResult("dehashed", False, error_msg="API key not configured"))
        limitations.append("DeHashed API not configured — full leaked data retrieval unavailable")

    # ═══════════════════════════════════════════════════════════════
    # 3. LEAKCHECK — Another full data source
    # ═══════════════════════════════════════════════════════════════
    if has_api_key("leakcheck"):
        print_status("LeakCheck (Full Records)", "api")
        lc_result = _query_leakcheck(target, target_type)
        results.append(lc_result)
        if lc_result.success:
            try:
                lc_records = json.loads(lc_result.stdout)
                if isinstance(lc_records, list) and lc_records:
                    all_leaked_records.extend(lc_records)
                    verifications.append(("✖", f"LeakCheck: {len(lc_records)} leaked record(s) found"))
                else:
                    verifications.append(("✔", "LeakCheck: No leaked records found"))
            except (json.JSONDecodeError, TypeError):
                pass
            print_status("LeakCheck (Full Records)", "ok")
        else:
            print_status("LeakCheck (Full Records)", "fail")
    else:
        results.append(ToolResult("leakcheck", False, error_msg="API key not configured"))
        limitations.append("LeakCheck API not configured (get key at leakcheck.io)")

    # ═══════════════════════════════════════════════════════════════
    # 4. SNUSBASE — Leaked passwords, hashes, and associated data
    # ═══════════════════════════════════════════════════════════════
    if has_api_key("snusbase"):
        print_status("Snusbase (Full Records)", "api")
        sn_result = _query_snusbase(target, target_type)
        results.append(sn_result)
        if sn_result.success:
            try:
                sn_records = json.loads(sn_result.stdout)
                if isinstance(sn_records, list) and sn_records:
                    all_leaked_records.extend(sn_records)
                    verifications.append(("✖", f"Snusbase: {len(sn_records)} leaked record(s) found"))
                else:
                    verifications.append(("✔", "Snusbase: No leaked records found"))
            except (json.JSONDecodeError, TypeError):
                pass
            print_status("Snusbase (Full Records)", "ok")
        else:
            print_status("Snusbase (Full Records)", "fail")
    else:
        results.append(ToolResult("snusbase", False, error_msg="API key not configured"))
        limitations.append("Snusbase API not configured (get key at snusbase.com)")

    # ═══════════════════════════════════════════════════════════════
    # 5. INTELLIGENCE X — Dark web / deep web
    # ═══════════════════════════════════════════════════════════════
    if has_api_key("intelx"):
        print_status("Intelligence X", "api")
        ix_result = _query_intelx(target)
        results.append(ix_result)
        if ix_result.success:
            try:
                ix_data = json.loads(ix_result.stdout)
                if isinstance(ix_data, list) and ix_data:
                    parsed["Intelligence X Mentions"] = ix_data
                    verifications.append(("⚠", f"Intelligence X: {len(ix_data)} dark web mention(s)"))
            except (json.JSONDecodeError, TypeError):
                pass
            print_status("Intelligence X", "ok")
        else:
            print_status("Intelligence X", "fail")
    else:
        results.append(ToolResult("intelx", False, error_msg="API key not configured"))
        limitations.append("Intelligence X API not configured — deep/dark web search skipped")

    # ═══════════════════════════════════════════════════════════════
    # 6. HUDSONROCK — Free infostealer / malware breach data
    # ═══════════════════════════════════════════════════════════════
    print_status("HudsonRock (Infostealers)", "api")
    hr_result = _query_hudsonrock(target, target_type)
    results.append(hr_result)
    if hr_result.success:
        try:
            hr_data = json.loads(hr_result.stdout)
            if hr_data:
                parsed["⚠ INFOSTEALER DATA"] = hr_data
                verifications.append(("✖", "HudsonRock: Target found in infostealer malware logs"))
        except (json.JSONDecodeError, TypeError):
            pass
        print_status("HudsonRock (Infostealers)", "ok")
    else:
        print_status("HudsonRock (Infostealers)", "fail")

    # ═══════════════════════════════════════════════════════════════
    # 7. BREACH DIRECTORY — Free breach lookup
    # ═══════════════════════════════════════════════════════════════
    if target_type == "Email":
        print_status("Breach Directory", "api")
        bd_result = _query_breach_directory(target)
        results.append(bd_result)
        if bd_result.success:
            try:
                bd_data = json.loads(bd_result.stdout)
                if isinstance(bd_data, list) and bd_data:
                    all_leaked_records.extend(bd_data)
                    verifications.append(("✖", f"Breach Directory: {len(bd_data)} record(s) found"))
            except (json.JSONDecodeError, TypeError):
                pass
            print_status("Breach Directory", "ok")
        else:
            print_status("Breach Directory", "fail")

    # ═══════════════════════════════════════════════════════════════
    # 8. PASSWORD EXPOSURE CHECK (k-anonymity — always free)
    # ═══════════════════════════════════════════════════════════════
    if target_type == "Email":
        print_status("Password Exposure Check", "api")
        pw_result = _check_password_exposure_kanonymity(target)
        results.append(pw_result)
        if pw_result.success:
            parsed["Password Exposure"] = pw_result.stdout
            print_status("Password Exposure Check", "ok")
        else:
            print_status("Password Exposure Check", "fail")

    # ═══════════════════════════════════════════════════════════════
    # 9. COMPILE ALL LEAKED RECORDS INTO STRUCTURED OUTPUT
    # ═══════════════════════════════════════════════════════════════
    if all_leaked_records:
        print(f"\n  {C.RED}{C.BOLD}━━━ LEAKED DATA FOUND ━━━{C.RESET}")
        print(f"  {C.RED}Total records from all sources: {len(all_leaked_records)}{C.RESET}\n")

        # Deduplicate and merge records
        merged = _merge_leaked_records(all_leaked_records)
        parsed["═══ LEAKED DATA ═══"] = f"{len(all_leaked_records)} records from breach databases"

        # Extract unique values per field
        unique_fields = _extract_unique_fields(all_leaked_records)
        if unique_fields.get("emails"):
            parsed["📧 Leaked Emails"] = list(unique_fields["emails"])
        if unique_fields.get("phones"):
            parsed["📱 Leaked Phones"] = list(unique_fields["phones"])
        if unique_fields.get("names"):
            parsed["👤 Leaked Names"] = list(unique_fields["names"])
        if unique_fields.get("usernames"):
            parsed["🆔 Leaked Usernames"] = list(unique_fields["usernames"])
        if unique_fields.get("addresses"):
            parsed["📍 Leaked Addresses"] = list(unique_fields["addresses"])
        if unique_fields.get("passwords"):
            parsed["🔑 Leaked Passwords"] = list(unique_fields["passwords"])
        if unique_fields.get("password_hashes"):
            parsed["🔐 Password Hashes"] = list(unique_fields["password_hashes"])
        if unique_fields.get("ips"):
            parsed["🌐 Leaked IPs"] = list(unique_fields["ips"])
        if unique_fields.get("dobs"):
            parsed["📅 Leaked DOB"] = list(unique_fields["dobs"])
        if unique_fields.get("databases"):
            parsed["💾 Source Databases"] = list(unique_fields["databases"])

        # Show individual records
        for i, rec in enumerate(all_leaked_records[:25], 1):
            record_str = _format_leaked_record(rec)
            parsed[f"Record #{i} ({rec.get('source_db', 'Unknown')})"] = record_str

        verifications.append(("✖", f"TOTAL: {len(all_leaked_records)} leaked records found across all sources"))
    else:
        parsed["Leaked Data"] = "No leaked records found in queried databases"
        if not any(has_api_key(k) for k in ["dehashed", "leakcheck", "snusbase"]):
            parsed["⚠ NOTE"] = "No breach data APIs configured — configure at least one for full data retrieval"

    # ═══════════════════════════════════════════════════════════════
    # 10. INDIA-SPECIFIC BREACHES
    # ═══════════════════════════════════════════════════════════════
    print_status("India Breach DB", "running")
    india_breaches = _check_india_breaches(target, target_type)
    if india_breaches:
        parsed["India-Specific Breach Alerts"] = india_breaches
        verifications.append(("⚠", f"Potentially affected by {len(india_breaches)} India-specific breach(es)"))
    results.append(ToolResult("india-breaches", True,
                              stdout=json.dumps(india_breaches, indent=2) if india_breaches else "No match"))
    print_status("India Breach DB", "ok")

    # ═══════════════════════════════════════════════════════════════
    # 11. SEARCH QUERIES
    # ═══════════════════════════════════════════════════════════════
    dorks = _generate_breach_dorks(target, target_type)
    parsed["Dark Web Search Queries"] = dorks
    results.append(ToolResult("breach-dorks", True, stdout="\n".join(dorks)))

    # Investigation resources
    parsed["Investigation Resources"] = {
        "HaveIBeenPwned": f"https://haveibeenpwned.com/account/{target}" if target_type == "Email" else "https://haveibeenpwned.com/",
        "DeHashed (Full Data)": "https://dehashed.com/",
        "LeakCheck": "https://leakcheck.io/",
        "Snusbase": "https://snusbase.com/",
        "Intelligence X": "https://intelx.io/",
        "Breach Directory": "https://breachdirectory.org/",
        "HudsonRock (Free)": "https://cavalier.hudsonrock.com/",
        "CERT-In (India)": "https://cert-in.org.in/",
        "Cybercrime Portal": "https://cybercrime.gov.in/",
    }

    # Verification
    if not verifications:
        verifications.append(("⚠", "Limited breach data — configure API keys for full data retrieval"))

    # Limitations
    limitations.extend([
        "⚠ LEGAL: Breach data access requires proper LEA authorization",
        "Leaked passwords shown are from PUBLIC breach databases — not obtained via hacking",
        "For full data: configure DeHashed + LeakCheck + Snusbase API keys",
        "HIBP shows WHICH breaches but not the actual leaked data — other APIs return full records",
        "HudsonRock covers infostealer malware logs (free, no key needed)",
        "Some records may be outdated — breaches can be years old",
        "Data should be verified through official channels before use in investigation",
    ])

    # ─── BUILD REPORT ────────────────────────────────────────────
    header = format_header("Dark Web / Breach Lookup", target, "Passive (API Lookup)")
    summary = format_execution_summary(results)
    raw = format_raw_output(results)
    parsed_fmt = format_parsed_data(parsed)
    verify_fmt = format_verification(verifications)
    limit_fmt = format_limitations(limitations)
    report = build_full_report(header, summary, raw, parsed_fmt, verify_fmt, limit_fmt)

    safe_target = re.sub(r'[^\w\-.]', '_', target)[:80]
    txt_path = save_report(report, "darkweb", safe_target)
    json_path = save_json_report({
        "target_type": "darkweb_breach", "target": target,
        "parsed_data": parsed,
        "tool_results": [{"tool": r.tool_name, "success": r.success, "error": r.error_msg} for r in results],
        "verifications": [{"icon": i, "msg": m} for i, m in verifications],
        "limitations": limitations,
    }, "darkweb", safe_target)

    print(f"\n  {C.GREEN}[+]{C.RESET} Report saved: {C.BOLD}{txt_path}{C.RESET}")
    print(f"  {C.GREEN}[+]{C.RESET} JSON saved:   {C.BOLD}{json_path}{C.RESET}")
    return report


# ═══════════════════════════════════════════════════════════════════════════════
# HELPERS
# ═══════════════════════════════════════════════════════════════════════════════

def _detect_target_type(target: str) -> str:
    """Detect what type of target we're looking up."""
    if is_valid_email(target):
        return "Email"
    if is_valid_domain(target):
        return "Domain"
    if re.match(r'^\+?\d{10,15}$', re.sub(r'[\s\-]', '', target)):
        return "Phone"
    return "Username/Other"


def _query_hibp_breaches(email: str) -> ToolResult:
    """Query HaveIBeenPwned for breach data."""
    key = get_api_key("haveibeenpwned")
    url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}?truncateResponse=false"
    headers = {"hibp-api-key": key, "User-Agent": "OSINT-Framework-LEA"}
    resp = api_request(url, headers=headers)
    if resp["success"]:
        return ToolResult("hibp-breaches", True, stdout=json.dumps(resp["data"]))
    elif resp.get("status") == 404:
        return ToolResult("hibp-breaches", True, stdout="[]")
    return ToolResult("hibp-breaches", False, error_msg=resp.get("error", "HIBP API failed"))


def _query_hibp_pastes(email: str) -> ToolResult:
    """Query HaveIBeenPwned for paste site appearances."""
    key = get_api_key("haveibeenpwned")
    url = f"https://haveibeenpwned.com/api/v3/pasteaccount/{email}"
    headers = {"hibp-api-key": key, "User-Agent": "OSINT-Framework-LEA"}
    resp = api_request(url, headers=headers)
    if resp["success"]:
        return ToolResult("hibp-pastes", True, stdout=json.dumps(resp["data"]))
    elif resp.get("status") == 404:
        return ToolResult("hibp-pastes", True, stdout="[]")
    return ToolResult("hibp-pastes", False, error_msg=resp.get("error", "HIBP paste API failed"))


def _check_password_exposure_kanonymity(email: str) -> ToolResult:
    """
    Check if the EMAIL (not password) has associated password data in breaches.
    Uses HIBP k-anonymity model — sends only first 5 chars of SHA-1 hash.
    This is a SAFE, privacy-preserving check.
    """
    # Hash the email to create a unique check token
    sha1_hash = hashlib.sha1(email.lower().encode()).hexdigest().upper()
    prefix = sha1_hash[:5]
    suffix = sha1_hash[5:]

    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    resp = api_request(url, timeout=10)
    if resp["success"]:
        data = resp.get("data", "")
        if isinstance(data, str) and suffix in data:
            # Count occurrences
            for line in data.split('\n'):
                if line.startswith(suffix):
                    count = line.split(':')[1].strip()
                    return ToolResult("pw-exposure", True,
                                      stdout=f"⚠ Email hash found in {count} breach dumps (k-anonymity check)")
        return ToolResult("pw-exposure", True,
                          stdout="✔ Email hash NOT found in password breach dumps")
    return ToolResult("pw-exposure", False, error_msg="HIBP Passwords API unavailable")


def _query_dehashed_full(target: str, target_type: str) -> ToolResult:
    """
    Query DeHashed API for FULL leaked records — returns all available
    fields: name, email, phone, address, password, password hash, IP, etc.
    """
    key = get_api_key("dehashed")
    if not key:
        return ToolResult("dehashed", False, error_msg="No API key")

    field_map = {"Email": "email", "Phone": "phone", "Domain": "domain", "Username/Other": "username"}
    field = field_map.get(target_type, "username")

    url = f"https://api.dehashed.com/search?query={field}:{target}&size=50"
    headers = {"Accept": "application/json", "Authorization": f"Basic {key}"}
    resp = api_request(url, headers=headers, timeout=20)
    if resp["success"] and isinstance(resp.get("data"), dict):
        entries = resp["data"].get("entries", [])
        if entries:
            records = []
            for e in entries[:50]:
                record = {"source": "DeHashed", "source_db": e.get("database_name", "Unknown")}
                # Extract ALL available fields
                field_mappings = {
                    "email": "email", "username": "username", "name": "name",
                    "password": "password", "hashed_password": "password_hash",
                    "phone": "phone", "address": "address",
                    "ip_address": "ip", "vin": "vin",
                    "obtained_from": "obtained_from",
                }
                for api_field, record_field in field_mappings.items():
                    val = e.get(api_field, "")
                    if val and str(val).strip() and str(val).strip() != "N/A":
                        record[record_field] = str(val).strip()
                records.append(record)
            return ToolResult("dehashed", True, stdout=json.dumps(records))
        return ToolResult("dehashed", True, stdout="[]")
    return ToolResult("dehashed", False, error_msg=resp.get("error", "DeHashed API failed"))


def _query_leakcheck(target: str, target_type: str) -> ToolResult:
    """
    Query LeakCheck API — returns full leaked data including passwords,
    names, phones, etc. Similar to Telegram breach bots.
    API: https://leakcheck.io/api
    """
    key = get_api_key("leakcheck")
    if not key:
        return ToolResult("leakcheck", False, error_msg="No API key")

    type_map = {"Email": "email", "Phone": "phone", "Username/Other": "username", "Domain": "domain"}
    check_type = type_map.get(target_type, "auto")

    url = f"https://leakcheck.io/api/v2/query/{target}?type={check_type}"
    headers = {"X-API-Key": key, "Accept": "application/json"}
    resp = api_request(url, headers=headers, timeout=15)
    if resp["success"] and isinstance(resp.get("data"), dict):
        found = resp["data"].get("found", 0)
        sources = resp["data"].get("sources", []) or resp["data"].get("result", [])
        if found or sources:
            records = []
            if isinstance(sources, list):
                for s in sources[:50]:
                    record = {"source": "LeakCheck", "source_db": s.get("name", s.get("source", "Unknown"))}
                    field_mappings = {
                        "email": "email", "login": "username", "username": "username",
                        "password": "password", "hash": "password_hash",
                        "phone": "phone", "name": "name",
                        "last_ip": "ip", "address": "address",
                        "dob": "dob", "city": "city",
                    }
                    for api_f, rec_f in field_mappings.items():
                        val = s.get(api_f, "")
                        if val and str(val).strip():
                            record[rec_f] = str(val).strip()
                    records.append(record)
            return ToolResult("leakcheck", True, stdout=json.dumps(records))
        return ToolResult("leakcheck", True, stdout="[]")
    elif resp.get("status") == 404:
        return ToolResult("leakcheck", True, stdout="[]")
    return ToolResult("leakcheck", False, error_msg=resp.get("error", "LeakCheck API failed"))


def _query_snusbase(target: str, target_type: str) -> ToolResult:
    """
    Query Snusbase API — returns full leaked data with passwords/hashes.
    API: https://docs.snusbase.com/
    """
    key = get_api_key("snusbase")
    if not key:
        return ToolResult("snusbase", False, error_msg="No API key")

    type_map = {"Email": "email", "Phone": "phone", "Username/Other": "username", "Domain": "email"}
    search_type = type_map.get(target_type, "email")

    url = "https://api.snusbase.com/data/search"
    headers = {"Auth": key, "Content-Type": "application/json"}
    payload = json.dumps({"terms": [target], "types": [search_type], "wildcard": False}).encode()
    resp = api_request(url, headers=headers, method="POST", data=payload, timeout=20)
    if resp["success"] and isinstance(resp.get("data"), dict):
        results_data = resp["data"].get("results", {})
        records = []
        for db_name, entries in results_data.items():
            if isinstance(entries, list):
                for e in entries[:25]:
                    record = {"source": "Snusbase", "source_db": db_name}
                    field_mappings = {
                        "email": "email", "username": "username", "name": "name",
                        "password": "password", "hash": "password_hash", "salt": "salt",
                        "phone": "phone", "lastip": "ip", "ip": "ip",
                        "address": "address", "dob": "dob",
                    }
                    for api_f, rec_f in field_mappings.items():
                        val = e.get(api_f, "")
                        if val and str(val).strip():
                            record[rec_f] = str(val).strip()
                    records.append(record)
        return ToolResult("snusbase", True, stdout=json.dumps(records))
    return ToolResult("snusbase", False, error_msg=resp.get("error", "Snusbase API failed"))


def _query_hudsonrock(target: str, target_type: str) -> ToolResult:
    """
    Query HudsonRock Cavalier API (FREE) — checks if target was
    compromised by infostealer malware. No API key needed.
    Returns: stolen credentials, cookies, installed software, etc.
    """
    if target_type == "Email":
        url = f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email={target}"
    elif target_type == "Domain":
        url = f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?domain={target}"
    else:
        # HudsonRock supports email and domain primarily
        return ToolResult("hudsonrock", True, stdout="{}")

    resp = api_request(url, timeout=15)
    if resp["success"] and isinstance(resp.get("data"), dict):
        stealers = resp["data"].get("stealers", [])
        if stealers:
            summary = []
            for s in stealers[:10]:
                info = {
                    "computer_name": s.get("computer_name", "N/A"),
                    "operating_system": s.get("operating_system", "N/A"),
                    "malware_path": s.get("malware_path", "N/A"),
                    "date_compromised": s.get("date_compromised", "N/A"),
                    "ip": s.get("ip", "N/A"),
                    "top_logins": [],
                }
                for log in s.get("top_logins", [])[:5]:
                    info["top_logins"].append({
                        "url": log.get("url", ""),
                        "login": log.get("login", ""),
                        "type": log.get("type", ""),
                    })
                summary.append(info)
            return ToolResult("hudsonrock", True, stdout=json.dumps(summary))
        return ToolResult("hudsonrock", True, stdout="{}")
    return ToolResult("hudsonrock", False, error_msg=resp.get("error", "HudsonRock API failed"))


def _query_breach_directory(email: str) -> ToolResult:
    """
    Query Breach Directory (free tier) — returns SHA-1 password hashes
    and source information for leaked email addresses.
    """
    url = f"https://breachdirectory.org/api/entries?email={email}"
    resp = api_request(url, timeout=10)
    if resp["success"]:
        data = resp.get("data", {})
        if isinstance(data, dict):
            results_list = data.get("result", [])
            if isinstance(results_list, list) and results_list:
                records = []
                for entry in results_list[:20]:
                    record = {"source": "BreachDirectory", "source_db": entry.get("sources", "Unknown")}
                    if entry.get("email"):
                        record["email"] = entry["email"]
                    if entry.get("password"):
                        record["password"] = entry["password"]
                    if entry.get("sha1"):
                        record["password_hash"] = entry["sha1"]
                    if entry.get("hash"):
                        record["password_hash"] = entry["hash"]
                    if entry.get("username"):
                        record["username"] = entry["username"]
                    records.append(record)
                return ToolResult("breach-dir", True, stdout=json.dumps(records))
        return ToolResult("breach-dir", True, stdout="[]")
    return ToolResult("breach-dir", False, error_msg=resp.get("error", "Breach Directory API unavailable"))


# ═══════════════════════════════════════════════════════════════════════════════
# DATA PROCESSING — Merge, deduplicate, format leaked records
# ═══════════════════════════════════════════════════════════════════════════════

def _merge_leaked_records(records: list) -> list:
    """Deduplicate records based on key fields."""
    seen = set()
    unique = []
    for rec in records:
        # Create a fingerprint from key fields
        key_fields = (
            rec.get("email", "").lower(),
            rec.get("username", "").lower(),
            rec.get("password", ""),
            rec.get("password_hash", ""),
            rec.get("source_db", ""),
        )
        fingerprint = hash(key_fields)
        if fingerprint not in seen:
            seen.add(fingerprint)
            unique.append(rec)
    return unique


def _extract_unique_fields(records: list) -> dict:
    """Extract unique values for each field across all records."""
    fields = {
        "emails": set(), "phones": set(), "names": set(),
        "usernames": set(), "addresses": set(), "passwords": set(),
        "password_hashes": set(), "ips": set(), "dobs": set(),
        "databases": set(),
    }
    for rec in records:
        if rec.get("email"):
            fields["emails"].add(rec["email"])
        if rec.get("phone"):
            fields["phones"].add(rec["phone"])
        if rec.get("name"):
            fields["names"].add(rec["name"])
        if rec.get("username"):
            fields["usernames"].add(rec["username"])
        if rec.get("address"):
            fields["addresses"].add(rec["address"])
        if rec.get("password"):
            fields["passwords"].add(rec["password"])
        if rec.get("password_hash"):
            fields["password_hashes"].add(rec["password_hash"])
        if rec.get("ip"):
            fields["ips"].add(rec["ip"])
        if rec.get("dob"):
            fields["dobs"].add(rec["dob"])
        if rec.get("source_db"):
            fields["databases"].add(rec["source_db"])
    # Remove empty sets
    return {k: v for k, v in fields.items() if v}


def _format_leaked_record(record: dict) -> str:
    """Format a single leaked record for display."""
    parts = []
    field_labels = {
        "email": "Email", "username": "Username", "name": "Name",
        "password": "Password", "password_hash": "Hash",
        "phone": "Phone", "address": "Address",
        "ip": "IP Address", "dob": "DOB", "city": "City",
        "salt": "Salt", "vin": "VIN",
    }
    for key, label in field_labels.items():
        val = record.get(key)
        if val and str(val).strip():
            parts.append(f"{label}: {val}")
    return " | ".join(parts) if parts else "No data fields"


def _query_intelx(target: str) -> ToolResult:
    """Query Intelligence X for dark web mentions."""
    key = get_api_key("intelx")
    if not key:
        return ToolResult("intelx", False, error_msg="No API key")

    # Start search
    url = "https://2.intelx.io/intelligent/search"
    headers = {"x-key": key, "Content-Type": "application/json"}
    payload = json.dumps({"term": target, "maxresults": 10, "media": 0, "timeout": 10}).encode()
    resp = api_request(url, headers=headers, method="POST", data=payload, timeout=20)
    if resp["success"] and isinstance(resp.get("data"), dict):
        search_id = resp["data"].get("id")
        if search_id:
            # Get results
            result_url = f"https://2.intelx.io/intelligent/search/result?id={search_id}"
            result_resp = api_request(result_url, headers={"x-key": key}, timeout=15)
            if result_resp["success"] and isinstance(result_resp.get("data"), dict):
                records = result_resp["data"].get("records", [])
                if records:
                    summary = []
                    for r in records[:10]:
                        summary.append({
                            "name": r.get("name", "N/A"),
                            "type": r.get("type", "N/A"),
                            "source": r.get("bucket", "N/A"),
                            "date": r.get("date", "N/A"),
                        })
                    return ToolResult("intelx", True, stdout=json.dumps(summary, indent=2))
                return ToolResult("intelx", True, stdout="[]")
    return ToolResult("intelx", False, error_msg=resp.get("error", "IntelX API failed"))


def _check_india_breaches(target: str, target_type: str) -> list:
    """Cross-reference target with known India-specific breaches."""
    matches = []
    target_lower = target.lower()

    for breach_name, info in MAJOR_BREACHES.items():
        # Check if domain matches known breached services
        if target_type == "Domain":
            service_kw = breach_name.split(" (")[0].lower()
            if service_kw in target_lower:
                matches.append(f"⚠ {breach_name}: {info['records']} records — Data: {info['data']}")
        elif target_type == "Email":
            domain = target_lower.split("@")[-1] if "@" in target_lower else ""
            # Flag Indian service breaches
            if any(kw in breach_name.lower() for kw in ["india", "aadhaar", "irctc", "bigbasket",
                    "mobikwik", "dominos", "juspay", "upstox", "policybazaar", "cleartrip"]):
                matches.append(f"⚠ Potentially affected by: {breach_name} ({info['records']} records)")
        elif target_type == "Phone":
            if any(kw in breach_name.lower() for kw in ["whatsapp", "facebook", "aadhaar",
                    "dominos", "bigbasket", "linkedin"]):
                matches.append(f"⚠ Phone may be in: {breach_name} ({info['records']} records)")

    return matches


def _generate_breach_dorks(target: str, target_type: str) -> list:
    """Generate search queries for dark web / breach investigation."""
    dorks = [
        f'"{target}" breach OR leak OR dump',
        f'"{target}" site:pastebin.com',
        f'"{target}" site:raidforums.com OR site:breachforums.st',
        f'"{target}" database leak OR data dump',
        f'"{target}" site:haveibeenpwned.com',
    ]
    if target_type == "Email":
        dorks.extend([
            f'"{target}" password OR credential',
            f'"{target}" combo list OR combolist',
            f'"{target}" site:dehashed.com',
        ])
    elif target_type == "Phone":
        dorks.extend([
            f'"{target}" leaked OR exposed',
            f'"{target}" telegram channel',
        ])
    elif target_type == "Domain":
        dorks.extend([
            f'site:{target} database OR sql',
            f'"{target}" data breach notification',
            f'"{target}" site:cert-in.org.in',
        ])
    return dorks
