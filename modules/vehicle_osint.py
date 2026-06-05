"""
Vehicle Number OSINT Module (India) — Public data only, respects IT Act & MoRTH.
Enhanced with RC status, challan history, and FASTag lookup support.
"""

import re
import json
from config.settings import has_api_key, get_api_key
from utils.helpers import (
    api_request, ToolResult, C, print_status,
    format_header, format_execution_summary, format_raw_output,
    format_parsed_data, format_verification, format_limitations,
    build_full_report, save_report, save_json_report, sanitize_input
)

STATE_CODES = {
    "AN": "Andaman & Nicobar", "AP": "Andhra Pradesh", "AR": "Arunachal Pradesh",
    "AS": "Assam", "BR": "Bihar", "CG": "Chhattisgarh", "CH": "Chandigarh",
    "DD": "Daman & Diu", "DL": "Delhi (NCT)", "DN": "Dadra & Nagar Haveli",
    "GA": "Goa", "GJ": "Gujarat", "HP": "Himachal Pradesh", "HR": "Haryana",
    "JH": "Jharkhand", "JK": "Jammu & Kashmir", "KA": "Karnataka",
    "KL": "Kerala", "LA": "Ladakh", "LD": "Lakshadweep",
    "MH": "Maharashtra", "ML": "Meghalaya", "MN": "Manipur",
    "MP": "Madhya Pradesh", "MZ": "Mizoram", "NL": "Nagaland",
    "OD": "Odisha", "OR": "Odisha (Old)", "PB": "Punjab", "PY": "Puducherry",
    "RJ": "Rajasthan", "SK": "Sikkim", "TN": "Tamil Nadu",
    "TR": "Tripura", "TS": "Telangana", "UK": "Uttarakhand",
    "UP": "Uttar Pradesh", "WB": "West Bengal",
}

# Known series letters with vehicle class mapping (only well-established ones)
VEHICLE_CLASSES = {
    "A": "Two-wheeler", "B": "Two-wheeler", "C": "Car/Jeep/Taxi",
    "D": "Three-wheeler", "E": "State Transport", "F": "Tourist Vehicle",
    "G": "Government Vehicle", "H": "Passenger Bus", "P": "Passenger Vehicle",
    "R": "Rickshaw", "S": "Special Purpose", "T": "Tourist/Taxi",
    "X": "Defense Vehicle", "Y": "Diplomatic Vehicle",
}

BH_YEAR_MAP = {"20":"2020","21":"2021","22":"2022","23":"2023","24":"2024","25":"2025","26":"2026"}


def investigate(vehicle_number: str) -> str:
    vehicle_number = sanitize_input(vehicle_number).upper().strip()
    vehicle_number = re.sub(r'[\s\-]', '', vehicle_number)

    results, parsed, verifications, limitations = [], {}, [], []

    print(f"\n{C.BOLD}{C.CYAN}[*] Starting Vehicle OSINT for: {C.GREEN}{vehicle_number}{C.RESET}")
    print(f"{C.DIM}    Mode: Passive (Public Data Only){C.RESET}\n")

    parsed["Vehicle Number"] = vehicle_number

    # Validate and parse
    fmt = _validate_and_parse(vehicle_number)
    if fmt.get("error"):
        return f"{C.RED}[!] {fmt['error']}{C.RESET}"

    parsed.update(fmt)
    results.append(ToolResult("format-analysis", True, stdout=json.dumps(fmt, indent=2)))

    # RTO decode
    rto = _decode_rto(fmt)
    parsed.update(rto)
    results.append(ToolResult("rto-decode", True, stdout=json.dumps(rto, indent=2)))

    # Registration year
    if fmt.get("type") == "BH_SERIES":
        yr = fmt.get("year_code", "")
        parsed["Est. Registration Year"] = BH_YEAR_MAP.get(yr, "Unknown")
    else:
        parsed["Est. Registration Year"] = "Cannot determine from number alone"

    # Vehicle class — FIX: use consistent key name
    series = fmt.get("series", "")
    if series and series[0] in VEHICLE_CLASSES:
        parsed["Possible Vehicle Class"] = f"{VEHICLE_CLASSES[series[0]]} (inferred from series '{series}' — may be inaccurate)"
    else:
        parsed["Possible Vehicle Class"] = f"Cannot determine from series '{series}' (not a known class code)"

    # Google dorks
    dorks = _generate_vehicle_dorks(vehicle_number)
    parsed["Search Queries"] = dorks
    results.append(ToolResult("search-queries", True, stdout="\n".join(dorks)))

    # ─── RC STATUS & CHALLAN CHECK LINKS ──────────────────────────
    print_status("RC/Challan Lookup", "running")
    rc_challan_info = _generate_rc_challan_links(vehicle_number,
                                                  fmt.get("state_code", ""))
    parsed.update(rc_challan_info)
    results.append(ToolResult("rc-challan-links", True,
                              stdout=json.dumps(rc_challan_info, indent=2)))
    print_status("RC/Challan Lookup", "ok")

    # ─── FASTag LOOKUP ────────────────────────────────────────────
    print_status("FASTag Info", "running")
    fastag_info = _generate_fastag_links(vehicle_number)
    parsed.update(fastag_info)
    results.append(ToolResult("fastag-links", True,
                              stdout=json.dumps(fastag_info, indent=2)))
    print_status("FASTag Info", "ok")

    # ─── INSURANCE CHECK ──────────────────────────────────────────
    print_status("Insurance Check", "running")
    insurance_info = _generate_insurance_links(vehicle_number)
    parsed.update(insurance_info)
    results.append(ToolResult("insurance-links", True,
                              stdout=json.dumps(insurance_info, indent=2)))
    print_status("Insurance Check", "ok")

    # ─── STOLEN VEHICLE CHECK ─────────────────────────────────────
    print_status("Stolen Vehicle DB", "running")
    stolen_info = _generate_stolen_check_links(vehicle_number)
    parsed.update(stolen_info)
    results.append(ToolResult("stolen-check", True,
                              stdout=json.dumps(stolen_info, indent=2)))
    print_status("Stolen Vehicle DB", "ok")

    # Official references
    parsed["Official Lookup"] = "https://vahan.parivahan.gov.in/vahan4dashboard/ (MoRTH Portal)"
    parsed["VAHAN Status Check"] = "https://vahan.parivahan.gov.in/nrservices/faces/user/searchstatus.xhtml"

    # Verification
    if fmt.get("state"):
        verifications.append(("✔", f"State identified: {fmt['state']}"))
    if fmt.get("format_valid"):
        verifications.append(("✔", "Number format valid per Indian registration standards"))
    if rto.get("RTO District") and "Not applicable" not in rto.get("RTO District", ""):
        verifications.append(("✔", f"RTO district: {rto['RTO District']}"))

    # Legal restrictions
    limitations.extend([
        "⚠ LEGAL NOTICE: Owner details (name, address, chassis/engine number) are restricted under Indian IT Act & MoRTH regulations",
        "Owner identity NOT retrieved or guessed",
        "Chassis & engine numbers require authorized access via Parivahan/VAHAN portal",
        "Insurance details require IRDAI/IIB authorized access",
        "This module provides ONLY publicly deducible information from the number format",
        "For full vehicle details, use official MoRTH/VAHAN/Parivahan channels with proper authorization",
    ])

    header = format_header("Vehicle (India)", vehicle_number, "Passive (Public Data Only)")
    summary = format_execution_summary(results)
    raw = format_raw_output(results)
    parsed_fmt = format_parsed_data(parsed)
    verify_fmt = format_verification(verifications)
    limit_fmt = format_limitations(limitations)
    report = build_full_report(header, summary, raw, parsed_fmt, verify_fmt, limit_fmt)

    txt_path = save_report(report, "vehicle", vehicle_number)
    json_path = save_json_report({
        "target_type": "vehicle_india", "target": vehicle_number, "parsed_data": parsed,
        "tool_results": [{"tool": r.tool_name, "success": r.success, "error": r.error_msg} for r in results],
        "verifications": [{"icon": i, "msg": m} for i, m in verifications],
        "limitations": limitations,
    }, "vehicle", vehicle_number)

    print(f"\n  {C.GREEN}[+]{C.RESET} Report saved: {C.BOLD}{txt_path}{C.RESET}")
    print(f"  {C.GREEN}[+]{C.RESET} JSON saved:   {C.BOLD}{json_path}{C.RESET}")
    return report


def _validate_and_parse(number):
    data = {"format_valid": False}
    std = re.match(r'^([A-Z]{2})(\d{2})([A-Z]{1,3})(\d{1,4})$', number)
    if std:
        sc = std.group(1)
        if sc not in STATE_CODES:
            data["error"] = f"Unknown state code: {sc}"
            return data
        return {"type":"STANDARD","format_valid":True,"state_code":sc,"state":STATE_CODES[sc],
                "rto_code":std.group(2),"series":std.group(3),"registration_number":std.group(4)}
    bh = re.match(r'^(\d{2})BH(\d{4})([A-Z]{1,2})$', number)
    if bh:
        return {"type":"BH_SERIES","format_valid":True,"state_code":"BH","state":"Bharat Series (Pan-India)",
                "year_code":bh.group(1),"registration_number":bh.group(2),"series":bh.group(3),"rto_code":"BH"}
    temp = re.match(r'^([A-Z]{2})(\d{2})T(\d{1,5})$', number)
    if temp and temp.group(1) in STATE_CODES:
        return {"type":"TEMPORARY","format_valid":True,"state_code":temp.group(1),
                "state":STATE_CODES[temp.group(1)],"rto_code":temp.group(2),
                "registration_number":temp.group(3),"series":"T (Temporary)"}
    data["error"] = f"Unrecognized format: {number}. Expected: MH12AB1234, 22BH1234AB, or MH12T12345"
    return data

def _decode_rto(fmt):
    if fmt.get("type") == "BH_SERIES":
        return {"RTO District": "Not applicable (Bharat Series — transferable across India)"}
    state, rto = fmt.get("state_code",""), fmt.get("rto_code","")
    if state and rto:
        return {"RTO Code":f"{state}-{rto}","State":STATE_CODES.get(state,"Unknown"),
                "RTO District":f"RTO district {rto} in {STATE_CODES.get(state,state)}",
                "RTO Lookup":f"Search: 'RTO {state}{rto}' for exact district office"}
    return {}

def _generate_vehicle_dorks(number):
    spaced = re.sub(r'([A-Z]{2})(\d{2})([A-Z]{1,3})(\d+)', r'\1 \2 \3 \4', number)
    dashed = re.sub(r'([A-Z]{2})(\d{2})([A-Z]{1,3})(\d+)', r'\1-\2-\3-\4', number)
    return [f'"{number}"',f'"{spaced}"',f'"{dashed}"',
            f'"{number}" site:parivahan.gov.in',f'"{number}" challan OR fine OR accident',
            f'"{number}" stolen OR theft OR FIR',
            f'"{number}" insurance OR claim',
            f'"{number}" site:echallan.parivahan.gov.in']


def _generate_rc_challan_links(number, state_code):
    """Generate links for RC status and e-challan check."""
    info = {}

    # E-Challan portal (national)
    info["E-Challan Check"] = {
        "National Portal": "https://echallan.parivahan.gov.in/index/accused/outer",
        "Check URL": f"https://echallan.parivahan.gov.in/ (Enter: {number})",
        "Instructions": "Enter vehicle number → View pending challans, fines, violations",
    }

    # RC Status
    info["RC Status Check"] = {
        "VAHAN Portal": f"https://vahan.parivahan.gov.in/nrservices/faces/user/searchstatus.xhtml",
        "mParivahan App": "Download mParivahan from Play Store for RC details",
        "Instructions": "Enter vehicle number → View registration status, owner details (limited)",
    }

    # State-specific challan portals
    state_portals = {
        "DL": "https://delhitrafficpolice.nic.in/notice/e-challan.html",
        "MH": "https://mahatrafficechallan.gov.in/",
        "KA": "https://www.bangaloretrafficpolice.in/echallan/",
        "TN": "https://eservices.tnpolice.gov.in/TELOTP/",
        "UP": "https://uptrafficpolice.gov.in/",
        "RJ": "https://traffic.rajasthan.gov.in/echallan/",
        "GJ": "https://www.digitalgujarat.gov.in/",
        "HR": "https://haryanatrafficpolice.gov.in/",
        "MP": "https://echallan.mp.gov.in/",
        "WB": "https://kolkatatrafficpolice.gov.in/",
        "TS": "https://echallan.tspolice.gov.in/",
        "AP": "https://echallan.ap.gov.in/",
        "PB": "https://punjabpolice.gov.in/",
        "BR": "https://biharpolice.bih.nic.in/",
        "JH": "https://jharkhandpolice.gov.in/",
        "KL": "https://www.keralapolice.gov.in/",
        "CG": "https://cgpolice.gov.in/",
    }
    if state_code in state_portals:
        info["State Challan Portal"] = {
            "URL": state_portals[state_code],
            "State": state_code,
        }

    return info


def _generate_fastag_links(number):
    """Generate FASTag and toll-related investigation links."""
    return {
        "FASTag Information": {
            "NHAI FASTag Portal": "https://www.ihmcl.com/",
            "FASTag Status Check": "https://fastag.ihmcl.com/ (For authorized LEA)",
            "My FASTag App": "Check via NHAI My FASTag app",
            "Note": "FASTag data shows toll plaza passages — useful for movement tracking",
            "LEA Access": "Request through NHAI with proper authorization / court order",
        },
        "Toll Movement (How to Obtain)": [
            "1. Obtain court order / SP-level authorization",
            "2. Write to IHMCL/NHAI with vehicle number and case details",
            "3. Request FASTag transaction history (shows toll plazas & timestamps)",
            "4. Cross-reference with suspect timeline",
        ],
    }


def _generate_insurance_links(number):
    """Generate vehicle insurance verification links."""
    return {
        "Insurance Verification": {
            "IIB Portal": "https://ib.iib.gov.in/ (Insurance Information Bureau)",
            "VAHAN Insurance": "https://vahan.parivahan.gov.in/ (Shows insurance status)",
            "Instructions": f"Enter vehicle number {number} to check insurance validity",
            "Note": "Insurance details show insurer, policy period, and vehicle class",
        },
    }


def _generate_stolen_check_links(number):
    """Generate stolen vehicle check resources."""
    return {
        "Stolen Vehicle Check": {
            "CCTNS (Crime & Criminal Tracking)": "https://ncrb.gov.in/ (LEA access only)",
            "State Police Stolen DB": "Check respective state police portal",
            "VAHAN Blacklist": "https://vahan.parivahan.gov.in/ (Blacklisted vehicles)",
            "Google Search": f'"{number}" stolen OR theft OR FIR OR missing',
            "Note": "Cross-reference with CCTNS database via authorized police access",
        },
    }
