"""
Phone Number OSINT Module — Caller ID / Name Lookup + Carrier + Location.

Name Lookup Methods (Truecaller-style):
  1. Truecaller API      — crowdsourced caller ID (Indian & global numbers)
  2. Twilio CallerName    — CNAM database lookup (works well for US/CA/IN)
  3. OpenCNAM             — US/Canadian caller ID database
  4. Telnyx CallerID      — telecom-grade CNAM lookup
  5. Google Dork reverse  — name leaks on public websites
  6. PhoneInfoga          — social media & data breach search
  7. WhatsApp/Telegram    — check if number is registered (name sometimes visible)
"""

import re
import json
import base64
from config.settings import check_tool, has_api_key, get_api_key, TOOL_TIMEOUT
from utils.helpers import (
    run_tool, api_request, ToolResult, C,
    print_status, normalize_country, url_encode_username,
    format_header, format_execution_summary, format_raw_output,
    format_parsed_data, format_verification, format_limitations,
    build_full_report, save_report, save_json_report,
    is_valid_phone, sanitize_input
)

COUNTRY_CODES = {
    "1": "United States / Canada", "7": "Russia / Kazakhstan",
    "20": "Egypt", "27": "South Africa", "30": "Greece", "31": "Netherlands",
    "33": "France", "34": "Spain", "39": "Italy", "44": "United Kingdom",
    "49": "Germany", "55": "Brazil", "61": "Australia", "81": "Japan",
    "82": "South Korea", "86": "China", "90": "Turkey", "91": "India",
    "92": "Pakistan", "93": "Afghanistan", "94": "Sri Lanka",
    "95": "Myanmar", "98": "Iran", "212": "Morocco", "234": "Nigeria",
    "254": "Kenya", "353": "Ireland", "380": "Ukraine", "420": "Czech Republic",
    "852": "Hong Kong", "880": "Bangladesh", "886": "Taiwan",
    "966": "Saudi Arabia", "971": "UAE", "972": "Israel", "977": "Nepal",
}

# Indian mobile series → telecom circle mapping (first 4 digits after 91)
INDIAN_SERIES = {
    "9034": "Haryana", "9812": "Haryana", "9813": "Haryana", "9416": "Haryana",
    "9414": "Rajasthan", "9413": "Rajasthan", "9829": "Rajasthan",
    "9810": "Delhi", "9811": "Delhi", "9818": "Delhi", "9871": "Delhi",
    "9820": "Mumbai", "9821": "Mumbai", "9819": "Mumbai",
    "9845": "Karnataka", "9844": "Karnataka",
    "9840": "Tamil Nadu", "9841": "Tamil Nadu",
    "9823": "Maharashtra", "9822": "Maharashtra",
    "9825": "Gujarat", "9824": "Gujarat",
    "9830": "Kolkata", "9831": "Kolkata",
    "9815": "Punjab", "9814": "Punjab",
    "9835": "Jharkhand", "9431": "Bihar",
    "9839": "UP East", "9838": "UP East", "9415": "UP East",
    "9837": "UP West", "9412": "UP West",
    "9826": "Madhya Pradesh", "9827": "Madhya Pradesh",
    "9861": "Odisha", "9437": "Odisha",
    "9848": "Andhra Pradesh", "9849": "Andhra Pradesh",
    "9846": "Kerala", "9847": "Kerala",
    "9863": "North East", "9436": "North East",
    "9816": "Himachal Pradesh", "9418": "Himachal Pradesh",
    "9419": "Jammu & Kashmir", "9906": "Jammu & Kashmir",
}


def investigate(phone: str) -> str:
    phone = sanitize_input(phone).strip()
    if not phone.startswith("+"):
        phone = "+" + phone
    cleaned = re.sub(r'[\s\-\(\)]', '', phone)
    if not is_valid_phone(cleaned):
        return f"{C.RED}[!] Invalid phone number: {phone}{C.RESET}"

    results, parsed, verifications, limitations = [], {}, [], []
    name_hits = {}  # Collect names from all sources

    print(f"\n{C.BOLD}{C.CYAN}[*] Starting Phone OSINT for: {C.GREEN}{phone}{C.RESET}")
    print(f"{C.DIM}    Mode: Passive (Legal Only){C.RESET}\n")

    parsed["Phone Number"] = phone
    parsed["Cleaned Number"] = cleaned

    # ═══════════════════════════════════════════════════════════════════
    # 1. COUNTRY & FORMAT DETECTION
    # ═══════════════════════════════════════════════════════════════════
    country_info = _detect_country(cleaned)
    parsed.update(country_info)
    results.append(ToolResult("country-detect", True, stdout=json.dumps(country_info, indent=2)))

    fmt = _analyze_format(cleaned)
    parsed.update(fmt)
    results.append(ToolResult("format-analysis", True, stdout=json.dumps(fmt, indent=2)))

    # Indian telecom circle detection
    if country_info.get("Country Code") == "+91":
        circle = _detect_indian_circle(cleaned)
        if circle:
            parsed["Telecom Circle (India)"] = circle

    # ═══════════════════════════════════════════════════════════════════
    # 2. CALLER ID / NAME LOOKUP (Truecaller-style)
    # ═══════════════════════════════════════════════════════════════════

    # ── 2a. Truecaller API ────────────────────────────────────────────
    if has_api_key("truecaller"):
        print_status("Truecaller", "api")
        tc = _query_truecaller(cleaned)
        results.append(tc)
        if tc.success:
            try:
                tc_data = json.loads(tc.stdout)
                if tc_data.get("name"):
                    parsed["Truecaller Lookup"] = tc_data
                    name_hits["Truecaller"] = tc_data.get("name", "")
                    verifications.append(("✔", f"Truecaller: Name found — {tc_data['name']}"))
                else:
                    parsed["Truecaller Lookup"] = {"Status": "Number not in Truecaller database"}
                print_status("Truecaller", "ok")
            except (json.JSONDecodeError, TypeError):
                print_status("Truecaller", "fail")
        else:
            print_status("Truecaller", "fail")
            limitations.append(f"Truecaller: {tc.error_msg}")
    else:
        results.append(ToolResult("truecaller", False, error_msg="Token not configured"))
        limitations.append("Truecaller skipped (no token) — see setup instructions below")

    # ── 2b. Twilio Caller Name (CNAM Lookup) ─────────────────────────
    if has_api_key("twilio_sid") and has_api_key("twilio_token"):
        print_status("Twilio CallerName", "api")
        tw_name = _query_twilio_caller_name(cleaned)
        results.append(tw_name)
        if tw_name.success:
            try:
                data = json.loads(tw_name.stdout)
                caller = data.get("caller_name", {})
                carrier = data.get("carrier", {})

                tw_parsed = {
                    "Country": data.get("country_code", "N/A"),
                    "National Format": data.get("national_format", "N/A"),
                }

                # Caller Name (the main thing we want)
                if caller and caller.get("caller_name"):
                    tw_parsed["Caller Name"] = caller["caller_name"]
                    tw_parsed["Caller Type"] = caller.get("caller_type", "N/A")
                    name_hits["Twilio CNAM"] = caller["caller_name"]
                    verifications.append(("✔", f"Twilio CNAM: {caller['caller_name']} ({caller.get('caller_type','')})"))
                else:
                    tw_parsed["Caller Name"] = "Not available in CNAM database"

                # Carrier info
                err_code = carrier.get("error_code") if carrier else None
                if carrier and not err_code:
                    tw_parsed["Carrier"] = carrier.get("name", "N/A")
                    tw_parsed["Carrier Type"] = carrier.get("type", "N/A")
                    tw_parsed["MCC"] = carrier.get("mobile_country_code", "N/A")
                    tw_parsed["MNC"] = carrier.get("mobile_network_code", "N/A")
                elif err_code:
                    tw_parsed["Carrier Status"] = f"Error {err_code}"

                parsed["Twilio Lookup"] = tw_parsed
                print_status("Twilio CallerName", "ok")
            except (json.JSONDecodeError, TypeError):
                print_status("Twilio CallerName", "fail")
        else:
            print_status("Twilio CallerName", "fail")
    else:
        results.append(ToolResult("twilio-callername", False, error_msg="API key not configured"))
        limitations.append("Twilio CallerName skipped (no SID/Token)")

    # ── 2c. OpenCNAM (US/CA numbers) ─────────────────────────────────
    if has_api_key("opencnam_sid") and has_api_key("opencnam_token"):
        print_status("OpenCNAM", "api")
        oc = _query_opencnam(cleaned)
        results.append(oc)
        if oc.success:
            try:
                oc_data = json.loads(oc.stdout)
                if oc_data.get("name"):
                    parsed["OpenCNAM Lookup"] = {
                        "Caller Name": oc_data["name"],
                        "Number": oc_data.get("number", "N/A"),
                        "Price": oc_data.get("price", "N/A"),
                    }
                    name_hits["OpenCNAM"] = oc_data["name"]
                    verifications.append(("✔", f"OpenCNAM: {oc_data['name']}"))
                print_status("OpenCNAM", "ok")
            except (json.JSONDecodeError, TypeError):
                print_status("OpenCNAM", "fail")
    else:
        results.append(ToolResult("opencnam", False, error_msg="API key not configured"))

    # ── 2d. Telnyx Number Lookup ──────────────────────────────────────
    if has_api_key("telnyx"):
        print_status("Telnyx", "api")
        tx = _query_telnyx(cleaned)
        results.append(tx)
        if tx.success:
            try:
                tx_data = json.loads(tx.stdout)
                if tx_data.get("caller_name"):
                    parsed["Telnyx Lookup"] = tx_data
                    name_hits["Telnyx"] = tx_data["caller_name"]
                    verifications.append(("✔", f"Telnyx: {tx_data['caller_name']}"))
                else:
                    parsed["Telnyx Lookup"] = tx_data
                print_status("Telnyx", "ok")
            except (json.JSONDecodeError, TypeError):
                print_status("Telnyx", "fail")
    else:
        results.append(ToolResult("telnyx", False, error_msg="API key not configured"))

    # ═══════════════════════════════════════════════════════════════════
    # 3. PHONEINFOGA (social media dork scanner)
    # ═══════════════════════════════════════════════════════════════════
    if check_tool("phoneinfoga"):
        r = run_tool(["phoneinfoga", "scan", "-n", cleaned], timeout=60, tool_name="phoneinfoga")
        results.append(r)
        if r.success and r.stdout.strip():
            pi_data = _parse_phoneinfoga(r.stdout)
            if pi_data:
                parsed["PhoneInfoga"] = pi_data
    else:
        results.append(ToolResult("phoneinfoga", False, error_msg="Not installed"))
        limitations.append("PhoneInfoga not available — install: https://github.com/sundowndev/phoneinfoga")

    # ═══════════════════════════════════════════════════════════════════
    # 4. GOOGLE DORK — NAME REVERSE SEARCH
    # ═══════════════════════════════════════════════════════════════════
    dorks = _generate_phone_dorks(phone, cleaned)
    parsed["Google Dork Queries"] = dorks
    results.append(ToolResult("google-dorks", True, stdout="\n".join(dorks)))

    # ═══════════════════════════════════════════════════════════════════
    # 5. NUMVERIFY (carrier + location)
    # ═══════════════════════════════════════════════════════════════════
    if has_api_key("numverify"):
        print_status("NumVerify", "api")
        nv = _query_numverify(cleaned)
        results.append(nv)
        if nv.success:
            try:
                data = json.loads(nv.stdout)
                parsed["NumVerify"] = {
                    "Valid": str(data.get("valid", "N/A")),
                    "Country": data.get("country_name", "N/A"),
                    "Location": data.get("location", "N/A"),
                    "Carrier": data.get("carrier", "N/A"),
                    "Line Type": data.get("line_type", "N/A"),
                }
                print_status("NumVerify", "ok")
            except (json.JSONDecodeError, TypeError):
                print_status("NumVerify", "fail")
        else:
            limitations.append(f"NumVerify: {nv.error_msg}")
    else:
        results.append(ToolResult("numverify-api", False, error_msg="API key not configured"))
        limitations.append("NumVerify skipped (no API key)")

    # ═══════════════════════════════════════════════════════════════════
    # 6. MESSAGING APP CHECKS (WhatsApp, Telegram)
    # ═══════════════════════════════════════════════════════════════════
    print(f"  {C.DIM}Checking messaging platforms...{C.RESET}")
    msg_results = _check_messaging_apps(cleaned)
    results.extend(msg_results)
    msg_found = {}
    for r in msg_results:
        if r.success:
            try:
                d = json.loads(r.stdout)
                msg_found[r.tool_name] = d
            except (json.JSONDecodeError, TypeError):
                msg_found[r.tool_name] = {"registered": True}
    if msg_found:
        parsed["Messaging App Presence"] = msg_found

    # ═══════════════════════════════════════════════════════════════════
    # CALLER ID SUMMARY (consolidate all name hits)
    # ═══════════════════════════════════════════════════════════════════
    if name_hits:
        parsed["📞 Caller ID / Name Results"] = name_hits
        # Find consensus name
        names = list(name_hits.values())
        if len(set(names)) == 1:
            verifications.append(("✔", f"Name confirmed by {len(names)} sources: {names[0]}"))
        else:
            verifications.append(("⚠", f"Different names from {len(names)} sources — verify manually"))
    else:
        parsed["📞 Caller ID / Name Results"] = {"Status": "No name found from available sources"}
        verifications.append(("⚠", "No caller name found — configure Truecaller/Twilio for name lookup"))

    # ═══════════════════════════════════════════════════════════════════
    # CROSS-VERIFICATION
    # ═══════════════════════════════════════════════════════════════════
    country_refs = {}
    if country_info.get("Country"):
        country_refs["country-detect"] = normalize_country(country_info["Country"])
    nv_data = parsed.get("NumVerify", {})
    if isinstance(nv_data, dict) and nv_data.get("Country") and nv_data["Country"] != "N/A":
        country_refs["NumVerify"] = normalize_country(nv_data["Country"])
    tw_data = parsed.get("Twilio Lookup", {})
    if isinstance(tw_data, dict) and tw_data.get("Country") and tw_data["Country"] != "N/A":
        country_refs["Twilio"] = normalize_country(tw_data["Country"])

    unique_countries = set(country_refs.values()) - {""}
    if len(unique_countries) == 1:
        verifications.append(("✔", f"Country verified by {len(country_refs)} sources: {unique_countries.pop()}"))
    elif len(unique_countries) > 1:
        verifications.append(("⚠", f"Country discrepancy: {dict(country_refs)}"))
    elif country_info.get("Country"):
        verifications.append(("✔", f"Country: {country_info['Country']}"))

    if parsed.get("NumVerify", {}).get("Valid") == "True":
        verifications.append(("✔", "Number validated as active"))
    if parsed.get("NumVerify", {}).get("Carrier","N/A") != "N/A":
        verifications.append(("✔", f"Carrier: {parsed['NumVerify']['Carrier']}"))

    limitations.extend([
        "STRICTLY PASSIVE: No call interception or SIM operations",
        "Caller names are crowdsourced — may be outdated or inaccurate",
        "MNP (Mobile Number Portability) makes carrier detection approximate",
    ])

    # ═══════════════════════════════════════════════════════════════════
    # BUILD REPORT
    # ═══════════════════════════════════════════════════════════════════
    header = format_header("Phone Number", phone, "Passive (Legal Only)")
    summary = format_execution_summary(results)
    raw = format_raw_output(results)
    parsed_fmt = format_parsed_data(parsed)
    verify_fmt = format_verification(verifications)
    limit_fmt = format_limitations(limitations)
    report = build_full_report(header, summary, raw, parsed_fmt, verify_fmt, limit_fmt)

    txt_path = save_report(report, "phone", cleaned)
    json_data = {
        "target_type": "phone", "target": phone,
        "parsed_data": parsed,
        "name_lookup_results": name_hits,
        "tool_results": [{"tool": r.tool_name, "success": r.success, "error": r.error_msg} for r in results],
        "verifications": [{"icon": i, "msg": m} for i, m in verifications],
        "limitations": limitations,
    }
    json_path = save_json_report(json_data, "phone", cleaned)

    print(f"\n  {C.GREEN}[+]{C.RESET} Report saved: {C.BOLD}{txt_path}{C.RESET}")
    print(f"  {C.GREEN}[+]{C.RESET} JSON saved:   {C.BOLD}{json_path}{C.RESET}")
    return report


# ═══════════════════════════════════════════════════════════════════════════════
# CALLER ID / NAME LOOKUP FUNCTIONS
# ═══════════════════════════════════════════════════════════════════════════════

def _query_truecaller(number: str) -> ToolResult:
    """
    Truecaller Caller ID lookup.
    
    Token can be obtained by:
      1. Install Truecaller app on Android
      2. Login with your number
      3. Extract the auth token using:
         - Truecaller API tools (github.com/sumithemmadi/truecallerjs)
         - Or intercept with mitmproxy
      4. The token looks like: a]--xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
    
    API: https://search5-noneu.truecaller.com/v2/search
    """
    token = get_api_key("truecaller")
    num = number.lstrip('+')
    
    # Truecaller uses country code separately
    cc = ""
    for length in (3, 2, 1):
        if num[:length] in COUNTRY_CODES or num[:length] in ("91","1","44","61"):
            cc = num[:length]
            break
    if not cc:
        cc = num[:2]

    url = f"https://search5-noneu.truecaller.com/v2/search?q={num}&countryCode={cc}&type=4&locAddr=&placement=SEARCHPAGE&encoding=json"
    headers = {
        "Authorization": f"Bearer {token}",
        "User-Agent": "Truecaller/13.0 (Android;13)",
    }
    resp = api_request(url, headers=headers, timeout=15)
    if resp["success"]:
        data = resp["data"]
        result = {}
        # Parse Truecaller response
        entries = data.get("data", [])
        if entries and len(entries) > 0:
            entry = entries[0]
            name = entry.get("name", "")
            if name:
                result["name"] = name
                result["name_type"] = entry.get("nameType", "N/A")
            # Phone details
            phones = entry.get("phones", [])
            if phones:
                p = phones[0]
                result["carrier"] = p.get("carrier", "N/A")
                result["type"] = p.get("type", "N/A")
                result["number_type"] = p.get("numberType", "N/A")
                result["country_code"] = p.get("countryCode", "N/A")
            # Address
            addrs = entry.get("addresses", [])
            if addrs:
                a = addrs[0]
                addr_parts = [a.get("city",""), a.get("region",""), a.get("countryName","")]
                result["address"] = ", ".join(p for p in addr_parts if p)
            # Internet addresses (email)
            inet = entry.get("internetAddresses", [])
            if inet:
                result["email"] = inet[0].get("id", "N/A")
            # Score / spam
            result["spam_score"] = str(entry.get("spamScore", "N/A"))
            result["spam_type"] = entry.get("spamType", "N/A")
            result["enhanced"] = str(entry.get("enhanced", False))

            return ToolResult("truecaller", True, stdout=json.dumps(result, indent=2))
        else:
            return ToolResult("truecaller", True, stdout=json.dumps({"name": None, "status": "not found"}))
    
    return ToolResult("truecaller", False, error_msg=resp.get("error", "Failed"))


def _query_twilio_caller_name(number: str) -> ToolResult:
    """
    Twilio Lookup v1 with CallerName AND Carrier.
    CallerName queries the CNAM database — returns the name registered 
    with the telecom provider (what shows on caller ID displays).
    """
    sid = get_api_key("twilio_sid")
    token = get_api_key("twilio_token")
    url = f"https://lookups.twilio.com/v1/PhoneNumbers/{number}?Type=caller-name&Type=carrier"
    auth = base64.b64encode(f"{sid}:{token}".encode()).decode()
    resp = api_request(url, headers={"Authorization": f"Basic {auth}"})
    if resp["success"]:
        return ToolResult("twilio-callername", True, stdout=json.dumps(resp["data"]))
    return ToolResult("twilio-callername", False, error_msg=resp.get("error", "Failed"))


def _query_opencnam(number: str) -> ToolResult:
    """
    OpenCNAM — professional caller ID database (works best for US/CA).
    Free tier: 10 lookups/month. Pro: $0.004/lookup.
    """
    sid = get_api_key("opencnam_sid")
    token = get_api_key("opencnam_token")
    url = f"https://api.opencnam.com/v3/phone/{number}?format=json&account_sid={sid}&auth_token={token}"
    resp = api_request(url, timeout=15)
    if resp["success"]:
        return ToolResult("opencnam", True, stdout=json.dumps(resp["data"]))
    return ToolResult("opencnam", False, error_msg=resp.get("error", "Failed"))


def _query_telnyx(number: str) -> ToolResult:
    """
    Telnyx Number Lookup — telecom-grade CNAM + carrier.
    Returns caller name, carrier, portability status, line type.
    """
    key = get_api_key("telnyx")
    url = f"https://api.telnyx.com/v2/number_lookup/{number}"
    headers = {
        "Authorization": f"Bearer {key}",
        "Accept": "application/json",
    }
    resp = api_request(url, headers=headers, timeout=15)
    if resp["success"]:
        data = resp["data"].get("data", {})
        result = {
            "caller_name": data.get("caller_name", {}).get("caller_name", ""),
            "caller_type": data.get("caller_name", {}).get("caller_type", "N/A"),
            "carrier": data.get("carrier", {}).get("name", "N/A"),
            "carrier_type": data.get("carrier", {}).get("type", "N/A"),
            "line_type": data.get("line_type", "N/A"),
            "portability": data.get("portability", {}).get("status", "N/A"),
            "country_code": data.get("country_code", "N/A"),
        }
        return ToolResult("telnyx", True, stdout=json.dumps(result, indent=2))
    return ToolResult("telnyx", False, error_msg=resp.get("error", "Failed"))


def _check_messaging_apps(number: str) -> list:
    """Check if number is registered on WhatsApp and Telegram."""
    results = []
    
    # WhatsApp — check via web endpoint existence
    # wa.me/{number} redirects if number exists on WhatsApp
    num = number.lstrip('+')
    resp = api_request(f"https://wa.me/{num}", timeout=10)
    if resp["success"]:
        results.append(ToolResult("whatsapp-check", True,
                                  stdout=json.dumps({"registered": True, "link": f"https://wa.me/{num}"})))
    else:
        status = resp.get("status", 0)
        if status == 404:
            results.append(ToolResult("whatsapp-check", False, error_msg="Number not on WhatsApp"))
        else:
            results.append(ToolResult("whatsapp-check", True,
                                      stdout=json.dumps({"registered": "likely", "link": f"https://wa.me/{num}",
                                                          "note": "wa.me link created — verify manually"})))
    
    # Telegram — t.me/+{number} (phone links)
    results.append(ToolResult("telegram-check", True,
                              stdout=json.dumps({"lookup_link": f"https://t.me/+{num}",
                                                  "note": "Open in Telegram app to check if registered"})))
    
    return results


# ═══════════════════════════════════════════════════════════════════════════════
# HELPER FUNCTIONS
# ═══════════════════════════════════════════════════════════════════════════════

def _detect_country(number: str) -> dict:
    digits = number.lstrip('+')
    for length in (3, 2, 1):
        prefix = digits[:length]
        if prefix in COUNTRY_CODES:
            return {"Country Code": f"+{prefix}", "Country": COUNTRY_CODES[prefix],
                    "National Number": digits[length:]}
    return {"Country Code": "Unknown", "Country": "Unknown", "National Number": digits}


def _analyze_format(number: str) -> dict:
    digits = number.lstrip('+')
    data = {"Total Digits": str(len(digits)),
            "Format": "International" if number.startswith('+') else "Unknown"}
    if digits.startswith("91") and len(digits) == 12:
        data["Number Type"] = "Indian Mobile"
        data["Starts With"] = digits[2:4]
    elif digits.startswith("1") and len(digits) == 11:
        data["Number Type"] = "NANP (US/CA)"
    elif digits.startswith("44") and len(digits) >= 12:
        data["Number Type"] = "UK"
    return data


def _detect_indian_circle(number: str) -> dict:
    """Detect Indian telecom circle from first 4 digits of national number."""
    digits = number.lstrip('+')
    if digits.startswith("91") and len(digits) == 12:
        national = digits[2:]
        prefix4 = national[:4]
        if prefix4 in INDIAN_SERIES:
            return {"Circle": INDIAN_SERIES[prefix4], "Prefix": prefix4}
        prefix3 = national[:3]
        for key, circle in INDIAN_SERIES.items():
            if key.startswith(prefix3):
                return {"Possible Circle": circle, "Prefix Match": prefix3}
    return {}


def _parse_phoneinfoga(output: str) -> dict:
    data = {}
    patterns = {
        "Country": r'Country:\s*(.+)',
        "Carrier": r'Carrier:\s*(.+)',
        "Line Type": r'(?:Line Type|Type):\s*(.+)',
        "Valid": r'Valid:\s*(.+)',
        "International Format": r'(?:International|E164):\s*(.+)',
        "Local Format": r'(?:Raw local|Local):\s*(.+)',
    }
    for label, pattern in patterns.items():
        m = re.search(pattern, output, re.IGNORECASE)
        if m:
            data[label] = m.group(1).strip()
    scanner_match = re.search(r'(\d+)\s+scanner\(s\)\s+succeeded', output)
    if scanner_match:
        data["Scanners Succeeded"] = scanner_match.group(1)
    return data if data else {"Raw Output": output[:500]}


def _generate_phone_dorks(phone: str, cleaned: str) -> list:
    formats = list(set([phone, cleaned, cleaned.lstrip('+')]))
    dorks = []
    for fmt in formats:
        dorks.extend([
            f'"{fmt}"',
            f'"{fmt}" site:linkedin.com',
            f'"{fmt}" site:facebook.com',
            f'"{fmt}" site:truecaller.com',
            f'"{fmt}" site:whocallsme.com',
            f'"{fmt}" name OR contact OR owner',
            f'intext:"{fmt}" filetype:pdf',
            f'intext:"{fmt}" filetype:xlsx OR filetype:csv',
        ])
    return dorks


def _query_numverify(number: str) -> ToolResult:
    key = get_api_key("numverify")
    num = number.lstrip('+')
    url = f"http://apilayer.net/api/validate?access_key={key}&number={num}&format=1"
    resp = api_request(url)
    if resp["success"]:
        return ToolResult("numverify-api", True, stdout=json.dumps(resp["data"]))
    return ToolResult("numverify-api", False, error_msg=resp.get("error", "Failed"))
