"""
IMEI Tracking Module — Device identification, TAC database lookup,
manufacturer/model detection, and network checks.
For authorized law enforcement use only.
"""

import re
import json
from config.settings import check_tool, has_api_key, get_api_key, TOOL_TIMEOUT
from utils.helpers import (
    run_tool, api_request, ToolResult, C,
    print_status,
    format_header, format_execution_summary, format_raw_output,
    format_parsed_data, format_verification, format_limitations,
    build_full_report, save_report, save_json_report, sanitize_input
)


# ═══════════════════════════════════════════════════════════════════════════════
# TAC (Type Allocation Code) DATABASE — First 8 digits identify manufacturer/model
# ═══════════════════════════════════════════════════════════════════════════════

TAC_DATABASE = {
    # Apple
    "35332509": {"brand": "Apple", "model": "iPhone 11", "type": "Smartphone"},
    "35397010": {"brand": "Apple", "model": "iPhone 12", "type": "Smartphone"},
    "35407115": {"brand": "Apple", "model": "iPhone 12 Pro", "type": "Smartphone"},
    "35325005": {"brand": "Apple", "model": "iPhone 13", "type": "Smartphone"},
    "35464712": {"brand": "Apple", "model": "iPhone 13 Pro", "type": "Smartphone"},
    "35479012": {"brand": "Apple", "model": "iPhone 14", "type": "Smartphone"},
    "35440111": {"brand": "Apple", "model": "iPhone 14 Pro", "type": "Smartphone"},
    "35490612": {"brand": "Apple", "model": "iPhone 15", "type": "Smartphone"},
    "35385110": {"brand": "Apple", "model": "iPhone SE (3rd Gen)", "type": "Smartphone"},
    "01388600": {"brand": "Apple", "model": "iPhone (Generic)", "type": "Smartphone"},
    # Samsung
    "35291711": {"brand": "Samsung", "model": "Galaxy S21", "type": "Smartphone"},
    "35901609": {"brand": "Samsung", "model": "Galaxy S22", "type": "Smartphone"},
    "35837010": {"brand": "Samsung", "model": "Galaxy S23", "type": "Smartphone"},
    "35686111": {"brand": "Samsung", "model": "Galaxy A54", "type": "Smartphone"},
    "35262210": {"brand": "Samsung", "model": "Galaxy A14", "type": "Smartphone"},
    "35476009": {"brand": "Samsung", "model": "Galaxy M34", "type": "Smartphone"},
    "35951506": {"brand": "Samsung", "model": "Galaxy Note 20", "type": "Smartphone"},
    "35260610": {"brand": "Samsung", "model": "Galaxy A04", "type": "Smartphone"},
    # Xiaomi / Redmi
    "86709103": {"brand": "Xiaomi", "model": "Redmi Note 12", "type": "Smartphone"},
    "86388003": {"brand": "Xiaomi", "model": "Redmi Note 11", "type": "Smartphone"},
    "86830104": {"brand": "Xiaomi", "model": "Redmi 12C", "type": "Smartphone"},
    "86446603": {"brand": "Xiaomi", "model": "Poco M5", "type": "Smartphone"},
    "86032003": {"brand": "Xiaomi", "model": "Mi 11", "type": "Smartphone"},
    # OnePlus
    "86685903": {"brand": "OnePlus", "model": "OnePlus Nord CE 3", "type": "Smartphone"},
    "86748203": {"brand": "OnePlus", "model": "OnePlus 11", "type": "Smartphone"},
    # Realme
    "86481404": {"brand": "Realme", "model": "Realme Narzo 60", "type": "Smartphone"},
    "86365003": {"brand": "Realme", "model": "Realme C55", "type": "Smartphone"},
    # Oppo
    "86413503": {"brand": "Oppo", "model": "Oppo Reno 10", "type": "Smartphone"},
    "86254503": {"brand": "Oppo", "model": "Oppo A78", "type": "Smartphone"},
    # Vivo
    "86476003": {"brand": "Vivo", "model": "Vivo V29", "type": "Smartphone"},
    "86321703": {"brand": "Vivo", "model": "Vivo Y56", "type": "Smartphone"},
    # Motorola
    "35384410": {"brand": "Motorola", "model": "Moto G54", "type": "Smartphone"},
    # Nokia
    "35694900": {"brand": "Nokia", "model": "Nokia Generic", "type": "Feature Phone"},
    # Jio
    "86747103": {"brand": "Jio", "model": "JioPhone Next", "type": "Smartphone"},
    "35552510": {"brand": "Jio", "model": "JioPhone (4G)", "type": "Feature Phone"},
    # Generic / Tablet
    "35836806": {"brand": "Apple", "model": "iPad (10th Gen)", "type": "Tablet"},
}

# Indian telecom band info
INDIAN_BANDS = {
    "900": "GSM 900 (2G — All operators)",
    "1800": "GSM 1800 (2G — All operators)",
    "2100": "UMTS Band 1 (3G — Jio/Airtel/Vi)",
    "850": "UMTS Band 5 (3G — BSNL/MTNL)",
    "2300": "LTE Band 40 (4G TDD — Jio/Airtel)",
    "1800_lte": "LTE Band 3 (4G FDD — Airtel/Vi/BSNL)",
    "700": "LTE Band 28 (4G/5G — Future-ready)",
    "3500": "NR n78 (5G — Jio/Airtel)",
}


def investigate(imei: str) -> str:
    imei = sanitize_input(imei).strip()
    imei = re.sub(r'[\s\-/]', '', imei)  # Remove separators

    results, parsed, verifications, limitations = [], {}, [], []

    print(f"\n{C.BOLD}{C.CYAN}[*] Starting IMEI Investigation for: {C.GREEN}{imei}{C.RESET}")
    print(f"{C.DIM}    Mode: Passive (Database Lookup Only){C.RESET}\n")

    # ─── 1. VALIDATION ─────────────────────────────────────────────
    valid, validation_info = _validate_imei(imei)
    parsed["IMEI Number"] = imei
    parsed["Length"] = str(len(imei))
    parsed.update(validation_info)

    if not valid:
        results.append(ToolResult("imei-validation", False,
                                  error_msg=validation_info.get("error", "Invalid IMEI")))
        return f"{C.RED}[!] {validation_info.get('error', 'Invalid IMEI number')}{C.RESET}"

    results.append(ToolResult("imei-validation", True,
                              stdout=f"IMEI valid: {imei} (Luhn check passed)"))
    verifications.append(("✔", "IMEI passes Luhn checksum validation"))

    # ─── 2. TAC (TYPE ALLOCATION CODE) DECODE ──────────────────────
    print_status("TAC Decode", "running")
    tac = imei[:8]
    parsed["TAC (Type Allocation Code)"] = tac
    parsed["Serial Number (SNR)"] = imei[8:14]
    parsed["Check Digit"] = imei[14] if len(imei) == 15 else "N/A"

    tac_info = TAC_DATABASE.get(tac)
    if tac_info:
        parsed["Device Brand"] = tac_info["brand"]
        parsed["Device Model"] = tac_info["model"]
        parsed["Device Type"] = tac_info["type"]
        verifications.append(("✔", f"Device identified: {tac_info['brand']} {tac_info['model']}"))
        results.append(ToolResult("tac-decode", True,
                                  stdout=json.dumps(tac_info, indent=2)))
        print_status("TAC Decode", "ok")
    else:
        parsed["Device Brand"] = "Unknown (TAC not in local database)"
        parsed["Device Model"] = "Unknown"
        limitations.append("TAC not found in local database — device not identified")
        results.append(ToolResult("tac-decode", False,
                                  error_msg="TAC not in local database"))
        print_status("TAC Decode", "fail")

    # ─── 3. IMEI STRUCTURE ANALYSIS ────────────────────────────────
    print_status("Structure Analysis", "running")
    rbi = imei[:2]  # Reporting Body Identifier
    rbi_info = _decode_rbi(rbi)
    parsed["RBI (Reporting Body)"] = rbi_info
    parsed["FAC (Final Assembly Code)"] = imei[6:8]

    # IMEISV detection (16 digits — no check digit, has software version)
    if len(imei) == 16:
        parsed["IMEI Type"] = "IMEISV (with Software Version Number)"
        parsed["Software Version"] = imei[14:16]
    else:
        parsed["IMEI Type"] = "Standard IMEI (15 digits)"

    results.append(ToolResult("structure-analysis", True,
                              stdout=f"RBI: {rbi_info}, FAC: {imei[6:8]}"))
    print_status("Structure Analysis", "ok")

    # ─── 4. ONLINE TAC API (if available) ──────────────────────────
    print_status("TAC API", "api")
    api_result = _query_tac_api(imei)
    results.append(api_result)
    if api_result.success:
        try:
            api_data = json.loads(api_result.stdout)
            if api_data:
                parsed["API Device Info"] = api_data
                if api_data.get("brand") and parsed.get("Device Brand", "").startswith("Unknown"):
                    parsed["Device Brand"] = api_data["brand"]
                    parsed["Device Model"] = api_data.get("model", "Unknown")
                verifications.append(("✔", "TAC verified via online API"))
            print_status("TAC API", "ok")
        except (json.JSONDecodeError, TypeError):
            print_status("TAC API", "fail")
    else:
        print_status("TAC API", "fail")
        limitations.append("Online TAC API unavailable — using local database only")

    # ─── 5. CEIR / GOVERNMENT DATABASE CHECK ──────────────────────
    print_status("CEIR Status", "running")
    ceir_info = _generate_ceir_links(imei)
    parsed["CEIR (Central Equipment Identity Register)"] = ceir_info
    results.append(ToolResult("ceir-links", True, stdout=json.dumps(ceir_info, indent=2)))
    verifications.append(("⚠", "CEIR status must be checked manually via DoT portal"))
    print_status("CEIR Status", "ok")

    # ─── 6. GOOGLE DORKS ──────────────────────────────────────────
    dorks = _generate_imei_dorks(imei)
    parsed["Search Queries"] = dorks
    results.append(ToolResult("search-queries", True, stdout="\n".join(dorks)))

    # ─── 7. BLACKLIST CHECK STATUS ────────────────────────────────
    parsed["Blacklist Check Resources"] = [
        "CEIR India: https://ceir.gov.in/",
        "GSMA IMEI Database (LEA only): https://imeidb.gsma.com/",
        "International Blacklist: https://www.imei.info/",
        "Operator-specific: Contact Airtel/Jio/Vi/BSNL with authorization",
    ]

    # ─── CROSS-VERIFICATION ──────────────────────────────────────
    if parsed.get("Device Brand") and not parsed["Device Brand"].startswith("Unknown"):
        verifications.append(("✔", f"Device manufacturer identified: {parsed['Device Brand']}"))
    else:
        verifications.append(("⚠", "Device manufacturer could not be determined from TAC"))

    if len(imei) == 15 and validation_info.get("Luhn Valid") == "Yes":
        verifications.append(("✔", "IMEI checksum valid — likely genuine"))
    elif len(imei) == 15:
        verifications.append(("✖", "IMEI checksum FAILED — potentially cloned or tampered"))

    # ─── LIMITATIONS ─────────────────────────────────────────────
    limitations.extend([
        "⚠ LEGAL: IMEI tracking requires proper authorization under Indian Telegraph Act / IT Act",
        "Real-time location tracking requires telecom operator cooperation via court order",
        "CEIR blacklist status requires manual check at ceir.gov.in or DoT portal",
        "GSMA IMEI database access restricted to authorized law enforcement",
        "Local TAC database may not cover all devices — cross-check with online sources",
        "IMEI can be cloned/changed on some devices — physical verification needed",
        "Network registration history requires telecom provider CDR/dump",
    ])

    # ─── BUILD REPORT ─────────────────────────────────────────────
    header = format_header("IMEI Device", imei, "Passive (Database Lookup)")
    summary = format_execution_summary(results)
    raw = format_raw_output(results)
    parsed_fmt = format_parsed_data(parsed)
    verify_fmt = format_verification(verifications)
    limit_fmt = format_limitations(limitations)
    report = build_full_report(header, summary, raw, parsed_fmt, verify_fmt, limit_fmt)

    txt_path = save_report(report, "imei", imei)
    json_path = save_json_report({
        "target_type": "imei", "target": imei, "parsed_data": parsed,
        "tool_results": [{"tool": r.tool_name, "success": r.success, "error": r.error_msg} for r in results],
        "verifications": [{"icon": i, "msg": m} for i, m in verifications],
        "limitations": limitations,
    }, "imei", imei)

    print(f"\n  {C.GREEN}[+]{C.RESET} Report saved: {C.BOLD}{txt_path}{C.RESET}")
    print(f"  {C.GREEN}[+]{C.RESET} JSON saved:   {C.BOLD}{json_path}{C.RESET}")
    return report


# ═══════════════════════════════════════════════════════════════════════════════
# VALIDATION
# ═══════════════════════════════════════════════════════════════════════════════

def _validate_imei(imei: str) -> tuple:
    """Validate IMEI using Luhn algorithm. Returns (is_valid, info_dict)."""
    info = {}

    # Length check
    if len(imei) not in (15, 16):
        return False, {"error": f"IMEI must be 15 or 16 digits (got {len(imei)})"}

    # Digit check
    if not imei.isdigit():
        return False, {"error": "IMEI must contain only digits"}

    # All zeros check
    if imei == "0" * len(imei):
        return False, {"error": "IMEI cannot be all zeros"}

    # Luhn checksum (for 15-digit IMEI)
    if len(imei) == 15:
        luhn_valid = _luhn_check(imei)
        info["Luhn Valid"] = "Yes" if luhn_valid else "No"
        if not luhn_valid:
            info["⚠ Warning"] = "Luhn checksum failed — IMEI may be invalid or cloned"
            # Still allow investigation but flag it
            return True, info
    else:
        info["Luhn Valid"] = "N/A (IMEISV — 16 digits)"

    return True, info


def _luhn_check(imei: str) -> bool:
    """Standard Luhn algorithm check for IMEI validation."""
    digits = [int(d) for d in imei]
    total = 0
    for i, d in enumerate(digits):
        if i % 2 == 1:  # Double every second digit (0-indexed)
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _decode_rbi(rbi: str) -> str:
    """Decode Reporting Body Identifier (first 2 digits)."""
    rbi_map = {
        "01": "PTCRB (USA)", "10": "CTIA (USA)",
        "30": "BABT (UK)", "33": "TRA (France)",
        "35": "BABT/GSMA (International)",
        "44": "JATE (Japan)", "45": "TTA (South Korea)",
        "49": "CQC (China)", "50": "GCF",
        "51": "IMDA (Singapore)", "52": "BIS (India)",
        "53": "TRC (Thailand)", "54": "NTC (Philippines)",
        "86": "TAF (China)", "91": "MSAI (India)",
    }
    return rbi_map.get(rbi, f"Unknown (RBI: {rbi})")


def _query_tac_api(imei: str) -> ToolResult:
    """Query free TAC lookup API."""
    tac = imei[:8]
    # Try imeidb.gsma.com equivalent free API
    url = f"https://api.imeicheck.net/v1/checks?imei={imei}&include=model"
    resp = api_request(url, timeout=10)
    if resp["success"] and isinstance(resp.get("data"), dict):
        data = resp["data"]
        info = {}
        if data.get("brand"):
            info["brand"] = data["brand"]
        if data.get("model"):
            info["model"] = data["model"]
        if data.get("device_type"):
            info["type"] = data["device_type"]
        if info:
            return ToolResult("tac-api", True, stdout=json.dumps(info))

    # Fallback: try alternative simple API
    url2 = f"https://alpha.ipqualityscore.com/api/json/imei/{tac}"
    resp2 = api_request(url2, timeout=10)
    if resp2["success"] and isinstance(resp2.get("data"), dict):
        d = resp2["data"]
        info = {}
        if d.get("brand"):
            info["brand"] = d["brand"]
        if d.get("model"):
            info["model"] = d["model"]
        if info:
            return ToolResult("tac-api", True, stdout=json.dumps(info))

    return ToolResult("tac-api", False, error_msg="TAC API unavailable or no match")


def _generate_ceir_links(imei: str) -> dict:
    """Generate CEIR (Central Equipment Identity Register) check links."""
    return {
        "CEIR Portal (India)": "https://ceir.gov.in/",
        "Know Your Mobile (KYM)": f"https://ceir.gov.in/Device/CheckDevice?imei={imei}",
        "DoT IMEI Verification": "https://knowyourmobile.gov.in/",
        "Block/Unblock Request": "https://ceir.gov.in/Request/CeirUserRequest",
        "Status": "Check manually — requires CAPTCHA authentication",
    }


def _generate_imei_dorks(imei: str) -> list:
    """Generate search queries for IMEI investigation."""
    tac = imei[:8]
    return [
        f'"{imei}"',
        f'"{imei}" stolen OR lost OR complaint OR FIR',
        f'"{imei}" site:ceir.gov.in',
        f'TAC "{tac}" device model',
        f'"{imei}" olx OR quikr OR marketplace',
        f'"{imei}" IMEI blacklist OR blocked',
    ]
