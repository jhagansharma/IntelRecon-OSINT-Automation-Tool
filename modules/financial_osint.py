"""
Financial / UPI Investigation Module — UPI ID lookup, bank IFSC info,
cryptocurrency wallet analysis for financial fraud cases.
For authorized law enforcement use only.
"""

import re
import json
from config.settings import has_api_key, get_api_key
from utils.helpers import (
    api_request, ToolResult, C,
    print_status,
    format_header, format_execution_summary, format_raw_output,
    format_parsed_data, format_verification, format_limitations,
    build_full_report, save_report, save_json_report, sanitize_input
)


# ═══════════════════════════════════════════════════════════════════════════════
# UPI PSP (Payment Service Provider) HANDLES
# ═══════════════════════════════════════════════════════════════════════════════

UPI_HANDLES = {
    # Major Banks
    "oksbi": "State Bank of India (SBI)",
    "sbi": "State Bank of India (SBI)",
    "okaxis": "Axis Bank",
    "okicici": "ICICI Bank",
    "okhdfcbank": "HDFC Bank",
    "hdfcbank": "HDFC Bank",
    "icici": "ICICI Bank",
    "axisbank": "Axis Bank",
    "axl": "Axis Bank",
    "idfcfirst": "IDFC First Bank",
    "idfc": "IDFC First Bank",
    "kotak": "Kotak Mahindra Bank",
    "pnb": "Punjab National Bank",
    "boi": "Bank of India",
    "cnrb": "Canara Bank",
    "unionbank": "Union Bank of India",
    "upi": "BHIM UPI (Generic)",
    "bob": "Bank of Baroda",
    "citi": "Citibank",
    "dbs": "DBS Bank",
    "federal": "Federal Bank",
    "indus": "IndusInd Bank",
    "kbl": "Karnataka Bank",
    "rbl": "RBL Bank",
    "yesbank": "YES Bank",
    "ybl": "YES Bank (PhonePe)",
    "ibl": "IDBI Bank",
    # Fintech / Payment Apps
    "paytm": "Paytm Payments Bank",
    "ptyes": "Paytm (YES Bank backend)",
    "ptaxis": "Paytm (Axis Bank backend)",
    "ptsbi": "Paytm (SBI backend)",
    "apl": "Amazon Pay",
    "amazonpay": "Amazon Pay",
    "waaxis": "WhatsApp Pay (Axis)",
    "wahdfcbank": "WhatsApp Pay (HDFC)",
    "wasbi": "WhatsApp Pay (SBI)",
    "waicici": "WhatsApp Pay (ICICI)",
    "gpay": "Google Pay",
    "oksbi": "Google Pay (SBI)",
    "okaxis": "Google Pay (Axis)",
    "okhdfcbank": "Google Pay (HDFC)",
    "okicici": "Google Pay (ICICI)",
    "freecharge": "Freecharge",
    "mobikwik": "MobiKwik",
    "slice": "Slice (Fintech)",
    "jupiter": "Jupiter (Fintech)",
    "fi": "Fi Money (Fintech)",
    "niyox": "Niyo (Fintech)",
    "cred": "CRED",
    # Small Finance / Payment Banks
    "airtel": "Airtel Payments Bank",
    "postbank": "India Post Payments Bank",
    "ippb": "India Post Payments Bank",
    "fino": "Fino Payments Bank",
    "jio": "Jio Payments Bank",
    # NPCI
    "npci": "NPCI (Regulator)",
}

# Cryptocurrency address patterns
CRYPTO_PATTERNS = {
    "Bitcoin (BTC)": r'^(1[a-km-zA-HJ-NP-Z1-9]{25,34}|3[a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-zA-HJ-NP-Z0-9]{25,90})$',
    "Ethereum (ETH)": r'^0x[0-9a-fA-F]{40}$',
    "Tether (USDT-ERC20)": r'^0x[0-9a-fA-F]{40}$',
    "Litecoin (LTC)": r'^[LM3][a-km-zA-HJ-NP-Z1-9]{26,33}$',
    "Bitcoin Cash (BCH)": r'^(bitcoincash:)?[qp][a-z0-9]{41}$',
    "Ripple (XRP)": r'^r[0-9a-zA-Z]{24,34}$',
    "Tron (TRX)": r'^T[a-zA-HJ-NP-Z0-9]{33}$',
    "Dogecoin (DOGE)": r'^D{1}[5-9A-HJ-NP-U]{1}[1-9A-HJ-NP-Za-km-z]{32}$',
}

# IFSC structure (first 4 chars = bank code)
IFSC_BANK_CODES = {
    "SBIN": "State Bank of India", "HDFC": "HDFC Bank",
    "ICIC": "ICICI Bank", "UTIB": "Axis Bank",
    "PUNB": "Punjab National Bank", "CNRB": "Canara Bank",
    "UBIN": "Union Bank of India", "BARB": "Bank of Baroda",
    "BKID": "Bank of India", "CORP": "Union Bank (erstwhile Corp Bank)",
    "IOBA": "Indian Overseas Bank", "ALLA": "Indian Bank (erstwhile Allahabad)",
    "IDIB": "IDBI Bank", "KKBK": "Kotak Mahindra Bank",
    "YESB": "YES Bank", "INDB": "IndusInd Bank",
    "FDRL": "Federal Bank", "RATN": "RBL Bank",
    "PYTM": "Paytm Payments Bank", "AIRP": "Airtel Payments Bank",
    "IPOS": "India Post Payments Bank", "JSFB": "Jana Small Finance Bank",
    "AUBL": "AU Small Finance Bank", "ESFB": "Equitas Small Finance Bank",
    "UCBA": "UCO Bank", "MAHB": "Bank of Maharashtra",
    "CBIN": "Central Bank of India", "SYNB": "Canara Bank (erstwhile Syndicate)",
    "VIJB": "Bank of Baroda (erstwhile Vijaya)", "ORBC": "PNB (erstwhile OBC)",
    "ANDB": "Union Bank (erstwhile Andhra Bank)", "CIUB": "City Union Bank",
    "KARB": "Karnataka Bank", "KVBL": "Karur Vysya Bank",
    "TMBL": "Tamilnad Mercantile Bank", "DLXB": "Dhanlaxmi Bank",
    "SIBL": "South Indian Bank", "CSBK": "CSB Bank",
    "DCBL": "DCB Bank", "IDFB": "IDFC First Bank",
    "SCBL": "Standard Chartered", "CITI": "Citibank",
    "HSBC": "HSBC India", "DBSS": "DBS Bank India",
}


def investigate(target: str) -> str:
    target = sanitize_input(target).strip()

    if not target:
        return f"{C.RED}[!] No input provided{C.RESET}"

    results, parsed, verifications, limitations = [], {}, [], []

    # Detect input type
    input_type = _detect_input_type(target)
    parsed["Input"] = target
    parsed["Detected Type"] = input_type

    print(f"\n{C.BOLD}{C.CYAN}[*] Starting Financial Investigation for: {C.GREEN}{target}{C.RESET}")
    print(f"{C.DIM}    Type: {input_type} | Mode: Passive (Legal Only){C.RESET}\n")

    if input_type == "UPI ID":
        _investigate_upi(target, results, parsed, verifications, limitations)
    elif input_type == "IFSC Code":
        _investigate_ifsc(target, results, parsed, verifications, limitations)
    elif input_type == "Bank Account":
        _investigate_bank_account(target, results, parsed, verifications, limitations)
    elif input_type.startswith("Crypto"):
        _investigate_crypto(target, input_type, results, parsed, verifications, limitations)
    else:
        return f"{C.RED}[!] Unrecognized format. Supported: UPI ID, IFSC code, bank account, crypto wallet{C.RESET}"

    # Common limitations
    limitations.extend([
        "⚠ LEGAL: Financial investigation requires proper authorization under IT Act / RBI regulations",
        "Account holder identity requires bank cooperation via court order / LEA request",
        "Transaction history requires NPCI / bank cooperation with proper authorization",
        "This module provides ONLY publicly deducible information",
        "No unauthorized access to banking systems is attempted",
    ])

    # Build report
    header = format_header("Financial Investigation", target, "Passive (Legal Only)")
    summary = format_execution_summary(results)
    raw = format_raw_output(results)
    parsed_fmt = format_parsed_data(parsed)
    verify_fmt = format_verification(verifications)
    limit_fmt = format_limitations(limitations)
    report = build_full_report(header, summary, raw, parsed_fmt, verify_fmt, limit_fmt)

    safe_target = re.sub(r'[^\w\-.]', '_', target)
    txt_path = save_report(report, "financial", safe_target)
    json_path = save_json_report({
        "target_type": "financial", "input_type": input_type, "target": target,
        "parsed_data": parsed,
        "tool_results": [{"tool": r.tool_name, "success": r.success, "error": r.error_msg} for r in results],
        "verifications": [{"icon": i, "msg": m} for i, m in verifications],
        "limitations": limitations,
    }, "financial", safe_target)

    print(f"\n  {C.GREEN}[+]{C.RESET} Report saved: {C.BOLD}{txt_path}{C.RESET}")
    print(f"  {C.GREEN}[+]{C.RESET} JSON saved:   {C.BOLD}{json_path}{C.RESET}")
    return report


# ═══════════════════════════════════════════════════════════════════════════════
# INPUT TYPE DETECTION
# ═══════════════════════════════════════════════════════════════════════════════

def _detect_input_type(target: str) -> str:
    """Detect whether input is UPI ID, IFSC, bank account, or crypto wallet."""
    # UPI ID: contains @
    if '@' in target and not re.match(r'^[^@]+@[^@]+\.[^@]+$', target):
        return "UPI ID"
    if '@' in target and re.search(r'@(' + '|'.join(UPI_HANDLES.keys()) + r')$', target.lower()):
        return "UPI ID"

    # IFSC: 4 letters + 0 + 6 alphanumeric
    if re.match(r'^[A-Z]{4}0[A-Z0-9]{6}$', target.upper()):
        return "IFSC Code"

    # Crypto wallet addresses
    for crypto_name, pattern in CRYPTO_PATTERNS.items():
        if re.match(pattern, target):
            return f"Crypto Wallet ({crypto_name})"

    # Bank account number (8-18 digits)
    cleaned = re.sub(r'[\s\-]', '', target)
    if cleaned.isdigit() and 8 <= len(cleaned) <= 18:
        return "Bank Account"

    # If it contains @ but didn't match above patterns, might still be UPI
    if '@' in target:
        return "UPI ID"

    return "Unknown"


# ═══════════════════════════════════════════════════════════════════════════════
# UPI INVESTIGATION
# ═══════════════════════════════════════════════════════════════════════════════

def _investigate_upi(upi_id: str, results, parsed, verifications, limitations):
    """Analyze a UPI ID — extract PSP, bank, and associated info."""
    upi_id = upi_id.lower().strip()
    parsed["UPI ID"] = upi_id

    # Split UPI ID
    parts = upi_id.rsplit('@', 1)
    if len(parts) != 2:
        results.append(ToolResult("upi-parse", False, error_msg="Invalid UPI format"))
        return

    username, handle = parts
    parsed["UPI Username"] = username
    parsed["UPI Handle"] = f"@{handle}"

    # Identify PSP/Bank
    print_status("UPI Handle Decode", "running")
    psp_info = UPI_HANDLES.get(handle, f"Unknown PSP ({handle})")
    parsed["Payment Service Provider"] = psp_info
    results.append(ToolResult("upi-handle-decode", True,
                              stdout=f"Handle @{handle} → {psp_info}"))
    print_status("UPI Handle Decode", "ok")

    # Analyze username pattern
    print_status("Username Analysis", "running")
    username_analysis = _analyze_upi_username(username)
    parsed.update(username_analysis)
    results.append(ToolResult("username-analysis", True,
                              stdout=json.dumps(username_analysis, indent=2)))
    print_status("Username Analysis", "ok")

    # Google dorks for UPI
    dorks = [
        f'"{upi_id}"',
        f'"{upi_id}" fraud OR scam OR complaint',
        f'"{upi_id}" site:cybercrime.gov.in',
        f'"{upi_id}" site:consumercomplaints.in',
        f'"{username}" UPI payment',
        f'"{upi_id}" olx OR quikr OR marketplace OR telegram',
    ]
    parsed["Search Queries"] = dorks
    results.append(ToolResult("search-queries", True, stdout="\n".join(dorks)))

    # Fraud reporting links
    parsed["Fraud Reporting"] = {
        "Cybercrime Portal": "https://cybercrime.gov.in/ (File complaint with UPI ID)",
        "NPCI Dispute": "https://www.npci.org.in/what-we-do/upi/dispute-redressal-mechanism",
        "RBI Ombudsman": "https://cms.rbi.org.in/",
        "Bank Grievance": f"Contact {psp_info} nodal officer with UPI ID",
    }

    # Verification
    if handle in UPI_HANDLES:
        verifications.append(("✔", f"UPI handle @{handle} identified: {psp_info}"))
    else:
        verifications.append(("⚠", f"UPI handle @{handle} not in known database"))

    # Phone number pattern detection
    phone_match = re.match(r'^(\d{10})$', username)
    if phone_match:
        parsed["⚠ Linked Phone (Likely)"] = f"+91{username} (UPI username is a phone number)"
        verifications.append(("✔", "UPI username appears to be a phone number — likely linked mobile"))
        limitations.append("Phone number link is inferred from UPI username pattern — needs verification")

    limitations.append("UPI account holder name requires bank/NPCI cooperation with court order")
    limitations.append("Transaction history requires NPCI authorization / bank cooperation")


def _analyze_upi_username(username: str) -> dict:
    """Analyze the username portion of UPI ID for patterns."""
    info = {}

    # Phone number pattern
    if re.match(r'^\d{10}$', username):
        info["Username Type"] = "Phone Number"
        info["Possible Phone"] = f"+91{username}"
    elif re.match(r'^\d+$', username):
        info["Username Type"] = "Numeric (possibly phone or account)"
    elif re.match(r'^[a-z]+\.\d+$', username):
        info["Username Type"] = "Name.Number pattern (bank-generated)"
    elif re.match(r'^[a-z]+[._][a-z]+$', username):
        info["Username Type"] = "Name pattern (likely real name)"
        parts = re.split(r'[._]', username)
        if len(parts) >= 2:
            info["Possible Name Parts"] = [p.title() for p in parts]
    elif re.match(r'^q\d+$', username):
        info["Username Type"] = "QR-generated (starts with 'q')"
    else:
        info["Username Type"] = "Custom/Mixed"

    info["Username Length"] = str(len(username))
    return info


# ═══════════════════════════════════════════════════════════════════════════════
# IFSC INVESTIGATION
# ═══════════════════════════════════════════════════════════════════════════════

def _investigate_ifsc(ifsc: str, results, parsed, verifications, limitations):
    """IFSC code investigation — identify bank and branch."""
    ifsc = ifsc.upper()
    parsed["IFSC Code"] = ifsc

    bank_code = ifsc[:4]
    branch_code = ifsc[5:]

    # Local database lookup
    print_status("IFSC Decode", "running")
    bank_name = IFSC_BANK_CODES.get(bank_code, f"Unknown Bank (code: {bank_code})")
    parsed["Bank Code"] = bank_code
    parsed["Bank Name"] = bank_name
    parsed["Branch Code"] = branch_code
    parsed["Format"] = f"{bank_code} (Bank) + 0 (Reserved) + {branch_code} (Branch)"
    results.append(ToolResult("ifsc-decode", True,
                              stdout=f"{ifsc} → {bank_name}, Branch: {branch_code}"))
    print_status("IFSC Decode", "ok")

    if bank_code in IFSC_BANK_CODES:
        verifications.append(("✔", f"Bank identified: {bank_name}"))
    else:
        verifications.append(("⚠", f"Bank code {bank_code} not in local database"))

    # RBI IFSC API lookup
    print_status("RBI IFSC API", "api")
    api_result = _query_ifsc_api(ifsc)
    results.append(api_result)
    if api_result.success:
        try:
            data = json.loads(api_result.stdout)
            ifsc_info = {
                "Bank": data.get("BANK", "N/A"),
                "Branch": data.get("BRANCH", "N/A"),
                "Address": data.get("ADDRESS", "N/A"),
                "City": data.get("CITY", "N/A"),
                "District": data.get("DISTRICT", "N/A"),
                "State": data.get("STATE", "N/A"),
                "Contact": data.get("CONTACT", "N/A"),
                "MICR Code": data.get("MICR", "N/A"),
                "UPI": "Yes" if data.get("UPI") else "No",
                "NEFT": "Yes" if data.get("NEFT") else "No",
                "RTGS": "Yes" if data.get("RTGS") else "No",
                "IMPS": "Yes" if data.get("IMPS") else "No",
            }
            parsed["Branch Details"] = ifsc_info
            verifications.append(("✔", f"Branch verified: {data.get('BRANCH', 'N/A')}, {data.get('CITY', 'N/A')}"))
            print_status("RBI IFSC API", "ok")
        except (json.JSONDecodeError, TypeError):
            print_status("RBI IFSC API", "fail")
    else:
        print_status("RBI IFSC API", "fail")
        limitations.append("IFSC API unavailable — branch details not retrieved")

    # Search queries
    dorks = [
        f'"{ifsc}" branch address',
        f'"{ifsc}" site:rbi.org.in',
        f'IFSC "{ifsc}" branch location',
    ]
    parsed["Search Queries"] = dorks
    results.append(ToolResult("search-queries", True, stdout="\n".join(dorks)))


def _query_ifsc_api(ifsc: str) -> ToolResult:
    """Query Razorpay IFSC API (free, public)."""
    url = f"https://ifsc.razorpay.com/{ifsc}"
    resp = api_request(url, timeout=10)
    if resp["success"] and isinstance(resp.get("data"), dict):
        return ToolResult("ifsc-api", True, stdout=json.dumps(resp["data"]))
    return ToolResult("ifsc-api", False, error_msg=resp.get("error", "Not found"))


# ═══════════════════════════════════════════════════════════════════════════════
# BANK ACCOUNT INVESTIGATION
# ═══════════════════════════════════════════════════════════════════════════════

def _investigate_bank_account(account: str, results, parsed, verifications, limitations):
    """Analyze bank account number format."""
    account = re.sub(r'[\s\-]', '', account)
    parsed["Account Number"] = account
    parsed["Account Length"] = str(len(account))

    print_status("Account Analysis", "running")

    # Identify possible bank from account number length/pattern
    patterns = _identify_bank_from_account(account)
    if patterns:
        parsed["Possible Banks"] = patterns
        verifications.append(("⚠", "Bank identification from account number is approximate — needs IFSC for certainty"))
    else:
        parsed["Possible Banks"] = "Could not determine from account number alone"

    results.append(ToolResult("account-analysis", True,
                              stdout=f"Account: {account}, Length: {len(account)}"))
    print_status("Account Analysis", "ok")

    parsed["⚠ Note"] = "Account number alone cannot identify bank branch. IFSC code is required."
    parsed["Action Required"] = "Obtain IFSC code from payment records/transaction details for full investigation"

    # Search queries
    dorks = [
        f'"{account}" fraud OR scam OR complaint',
        f'"{account}" site:cybercrime.gov.in',
        f'account "{account}" bank',
    ]
    parsed["Search Queries"] = dorks
    results.append(ToolResult("search-queries", True, stdout="\n".join(dorks)))

    limitations.append("Bank account holder details require bank cooperation via court order")
    limitations.append("Account number alone insufficient — IFSC code needed for branch identification")


def _identify_bank_from_account(account: str) -> list:
    """Attempt to identify bank from account number pattern."""
    length = len(account)
    possible = []

    # Common patterns (approximate — NOT definitive)
    if length == 11 and account.startswith(("1", "2", "3", "5", "6")):
        possible.append("SBI (11-digit format)")
    if length == 13:
        possible.append("HDFC Bank / Axis Bank (13-digit format)")
    if length == 12:
        possible.append("ICICI Bank / PNB (12-digit format)")
    if length == 14:
        possible.append("Bank of Baroda / Canara Bank (14-digit format)")
    if length == 15:
        possible.append("Union Bank / Indian Bank (15-digit format)")
    if length == 16:
        possible.append("Kotak / IndusInd (16-digit format)")
    if length == 9 or length == 10:
        possible.append("Post Office Savings / Cooperative Bank")

    if not possible:
        possible.append(f"{length}-digit account — bank not determinable from length alone")

    return possible


# ═══════════════════════════════════════════════════════════════════════════════
# CRYPTOCURRENCY INVESTIGATION
# ═══════════════════════════════════════════════════════════════════════════════

def _investigate_crypto(address: str, crypto_type: str, results, parsed, verifications, limitations):
    """Investigate cryptocurrency wallet address."""
    parsed["Wallet Address"] = address
    parsed["Cryptocurrency"] = crypto_type

    # Determine blockchain
    if "Bitcoin" in crypto_type:
        _investigate_btc(address, results, parsed, verifications)
    elif "Ethereum" in crypto_type or "USDT" in crypto_type:
        _investigate_eth(address, results, parsed, verifications)
    elif "Tron" in crypto_type:
        _investigate_trx(address, results, parsed, verifications)
    else:
        parsed["Note"] = "Detailed blockchain analysis not yet supported for this currency"
        results.append(ToolResult("crypto-analysis", True,
                                  stdout=f"Identified as {crypto_type}"))

    # Common crypto search queries
    dorks = [
        f'"{address}"',
        f'"{address}" scam OR fraud OR stolen',
        f'"{address}" site:bitcoinabuse.com',
        f'"{address}" ransomware OR darknet',
    ]
    parsed["Search Queries"] = dorks
    results.append(ToolResult("crypto-dorks", True, stdout="\n".join(dorks)))

    # Investigation resources
    parsed["Investigation Resources"] = {
        "Bitcoin Abuse DB": f"https://www.bitcoinabuse.com/reports/{address}",
        "Blockchain Explorer": _get_explorer_url(address, crypto_type),
        "Chainalysis (LEA)": "https://www.chainalysis.com/ (Requires LEA license)",
        "Crystal Blockchain": "https://crystalblockchain.com/ (AML tool)",
    }

    limitations.extend([
        "Cryptocurrency tracing requires specialized tools (Chainalysis/Crystal) for full analysis",
        "Wallet owner identity requires exchange cooperation via court order",
        "Mixing/tumbling services can obscure transaction history",
        "Multi-sig wallets may have multiple owners",
    ])


def _investigate_btc(address: str, results, parsed, verifications):
    """Bitcoin address investigation via public blockchain API."""
    print_status("Blockchain.info", "api")
    url = f"https://blockchain.info/rawaddr/{address}?limit=5"
    resp = api_request(url, timeout=15)
    if resp["success"] and isinstance(resp.get("data"), dict):
        data = resp["data"]
        btc_info = {
            "Total Received": f"{data.get('total_received', 0) / 1e8:.8f} BTC",
            "Total Sent": f"{data.get('total_sent', 0) / 1e8:.8f} BTC",
            "Final Balance": f"{data.get('final_balance', 0) / 1e8:.8f} BTC",
            "Transaction Count": str(data.get("n_tx", 0)),
        }
        parsed["Bitcoin Wallet Info"] = btc_info
        results.append(ToolResult("btc-blockchain", True, stdout=json.dumps(btc_info, indent=2)))
        verifications.append(("✔", f"Bitcoin address found — {data.get('n_tx', 0)} transactions"))
        print_status("Blockchain.info", "ok")

        # Recent transactions
        txs = data.get("txs", [])
        if txs:
            recent = []
            for tx in txs[:5]:
                recent.append({
                    "hash": tx.get("hash", "")[:16] + "...",
                    "time": tx.get("time", "N/A"),
                    "result": f"{tx.get('result', 0) / 1e8:.8f} BTC",
                })
            parsed["Recent Transactions (last 5)"] = [json.dumps(t) for t in recent]
    else:
        results.append(ToolResult("btc-blockchain", False,
                                  error_msg=resp.get("error", "API unavailable")))
        print_status("Blockchain.info", "fail")

    # Bitcoin Abuse check
    print_status("Bitcoin Abuse DB", "api")
    abuse_url = f"https://www.bitcoinabuse.com/api/reports/check?address={address}"
    abuse_resp = api_request(abuse_url, timeout=10)
    if abuse_resp["success"]:
        abuse_data = abuse_resp.get("data", {})
        count = abuse_data.get("count", 0) if isinstance(abuse_data, dict) else 0
        if count > 0:
            parsed["⚠ ABUSE REPORTS"] = f"{count} reports on BitcoinAbuse.com"
            verifications.append(("✖", f"Address flagged — {count} abuse reports found"))
        else:
            parsed["Abuse Reports"] = "None found on BitcoinAbuse.com"
            verifications.append(("✔", "No abuse reports found"))
        results.append(ToolResult("btc-abuse", True, stdout=f"Abuse reports: {count}"))
        print_status("Bitcoin Abuse DB", "ok")
    else:
        results.append(ToolResult("btc-abuse", False, error_msg="API unavailable"))
        print_status("Bitcoin Abuse DB", "fail")


def _investigate_eth(address: str, results, parsed, verifications):
    """Ethereum address investigation."""
    print_status("Etherscan", "api")
    # Free Etherscan API (rate-limited)
    url = f"https://api.etherscan.io/api?module=account&action=balance&address={address}&tag=latest"
    resp = api_request(url, timeout=15)
    if resp["success"] and isinstance(resp.get("data"), dict):
        balance_wei = resp["data"].get("result", "0")
        try:
            balance_eth = int(balance_wei) / 1e18
            parsed["ETH Balance"] = f"{balance_eth:.6f} ETH"
            verifications.append(("✔", f"Ethereum address verified — balance: {balance_eth:.6f} ETH"))
        except (ValueError, TypeError):
            parsed["ETH Balance"] = "Unable to parse"
        results.append(ToolResult("eth-balance", True,
                                  stdout=f"Balance: {balance_wei} wei"))
        print_status("Etherscan", "ok")
    else:
        results.append(ToolResult("eth-balance", False,
                                  error_msg=resp.get("error", "API unavailable")))
        print_status("Etherscan", "fail")


def _investigate_trx(address: str, results, parsed, verifications):
    """TRON address investigation."""
    print_status("Tronscan", "api")
    url = f"https://apilist.tronscan.org/api/account?address={address}"
    resp = api_request(url, timeout=15)
    if resp["success"] and isinstance(resp.get("data"), dict):
        data = resp["data"]
        trx_info = {
            "Balance": f"{data.get('balance', 0) / 1e6:.2f} TRX",
            "Transactions": str(data.get("totalTransactionCount", 0)),
            "Token Transfers": str(data.get("transactions", 0)),
            "Created": str(data.get("date_created", "N/A")),
        }
        parsed["TRON Wallet Info"] = trx_info
        results.append(ToolResult("trx-info", True, stdout=json.dumps(trx_info, indent=2)))
        verifications.append(("✔", "TRON address found on blockchain"))
        print_status("Tronscan", "ok")
    else:
        results.append(ToolResult("trx-info", False,
                                  error_msg=resp.get("error", "API unavailable")))
        print_status("Tronscan", "fail")


def _get_explorer_url(address: str, crypto_type: str) -> str:
    """Get appropriate blockchain explorer URL."""
    if "Bitcoin" in crypto_type:
        return f"https://www.blockchain.com/explorer/addresses/btc/{address}"
    elif "Ethereum" in crypto_type or "USDT" in crypto_type:
        return f"https://etherscan.io/address/{address}"
    elif "Tron" in crypto_type:
        return f"https://tronscan.org/#/address/{address}"
    elif "Litecoin" in crypto_type:
        return f"https://blockchair.com/litecoin/address/{address}"
    elif "Ripple" in crypto_type:
        return f"https://xrpscan.com/account/{address}"
    return f"Search: '{address}' on appropriate blockchain explorer"
