"""
IP Address OSINT Module — Full investigation with VPN/Proxy/Tor detection.
"""

import re
import json
from config.settings import check_tool, has_api_key, get_api_key, TOOL_TIMEOUT, NMAP_TIMEOUT
from utils.helpers import (
    run_tool, api_request, ToolResult, C,
    print_status, normalize_country,
    format_header, format_execution_summary, format_raw_output,
    format_parsed_data, format_verification, format_limitations,
    build_full_report, save_report, save_json_report,
    is_valid_ip, sanitize_input
)
from utils.signatures import VPN_PROXY_SIGNATURES


def investigate(ip: str, active: bool = False) -> str:
    ip = sanitize_input(ip).strip()
    if not is_valid_ip(ip):
        return f"{C.RED}[!] Invalid IPv4: {ip}{C.RESET}"

    mode = "Passive + Active" if active else "Passive"
    results, parsed, verifications, limitations = [], {}, [], []

    print(f"\n{C.BOLD}{C.CYAN}[*] Starting IP OSINT for: {C.GREEN}{ip}{C.RESET}")
    print(f"{C.DIM}    Mode: {mode}{C.RESET}\n")

    # ═══════════════════════════════════════════════════════════════════
    # 1. WHOIS (Full extraction)
    # ═══════════════════════════════════════════════════════════════════
    if check_tool("whois"):
        r = run_tool(["whois", ip], tool_name="whois")
        results.append(r)
        if r.success:
            parsed.update(_parse_ip_whois(r.stdout))
    else:
        results.append(ToolResult("whois", False, error_msg="Not installed"))

    # ═══════════════════════════════════════════════════════════════════
    # 2. RDAP for IP
    # ═══════════════════════════════════════════════════════════════════
    print_status("RDAP", "api")
    rdap = _query_rdap_ip(ip)
    results.append(rdap)
    if rdap.success:
        try:
            rdap_data = json.loads(rdap.stdout)
            rdap_parsed = _parse_rdap_ip(rdap_data)
            if rdap_parsed:
                parsed["RDAP Data"] = rdap_parsed
            print_status("RDAP", "ok")
        except (json.JSONDecodeError, TypeError):
            print_status("RDAP", "fail")
    else:
        print_status("RDAP", "fail")

    # ═══════════════════════════════════════════════════════════════════
    # 3. REVERSE DNS
    # ═══════════════════════════════════════════════════════════════════
    if check_tool("dig"):
        r = run_tool(["dig", "-x", ip, "+short"], tool_name="dig-reverse")
        results.append(r)
        if r.success and r.stdout.strip():
            ptrs = [h.strip().rstrip('.') for h in r.stdout.strip().split('\n')
                    if h.strip() and not h.strip().startswith(';')]
            if ptrs:
                parsed["Reverse DNS (PTR)"] = ptrs

    if check_tool("host"):
        r = run_tool(["host", ip], tool_name="host-reverse")
        results.append(r)
        if r.success:
            ptrs = re.findall(r'pointer\s+(\S+)', r.stdout)
            if ptrs:
                parsed["PTR Records"] = [p.rstrip('.') for p in ptrs]
        elif "not found" in (r.stderr + r.stdout).lower():
            results[-1] = ToolResult("host-reverse", True, stdout="No PTR record found")

    # ═══════════════════════════════════════════════════════════════════
    # 4. GEOLOCATION
    # ═══════════════════════════════════════════════════════════════════
    if check_tool("geoiplookup"):
        r = run_tool(["geoiplookup", ip], tool_name="geoiplookup")
        results.append(r)
        if r.success:
            geo = re.search(r'GeoIP Country Edition:\s*(\S+),\s*(.+)', r.stdout)
            if geo:
                parsed["GeoIP Country"] = f"{geo.group(2).strip()} ({geo.group(1)})"

    if check_tool("ipcalc"):
        r = run_tool(["ipcalc", ip], tool_name="ipcalc")
        results.append(r)

    # ═══════════════════════════════════════════════════════════════════
    # 5. TRACEROUTE
    # ═══════════════════════════════════════════════════════════════════
    if check_tool("traceroute"):
        r = run_tool(["traceroute", "-m", "15", "-w", "2", ip], timeout=60, tool_name="traceroute")
        results.append(r)

    # ═══════════════════════════════════════════════════════════════════
    # 6. ACTIVE: NMAP
    # ═══════════════════════════════════════════════════════════════════
    if active and check_tool("nmap"):
        r = run_tool(["nmap", "-F", "-Pn", "-sV", ip], timeout=NMAP_TIMEOUT, tool_name="nmap")
        results.append(r)
        if r.success:
            ports = _parse_nmap(r.stdout)
            if ports:
                parsed["Open Ports (nmap)"] = ports
    elif not active:
        limitations.append("Active scanning skipped (passive mode)")

    # ═══════════════════════════════════════════════════════════════════
    # 7. VPN / PROXY / TOR / CDN DETECTION
    # ═══════════════════════════════════════════════════════════════════
    vpn_detection = {"IP": ip}

    # ── 7a. IPInfo ───────────────────────────────────────────────────
    if has_api_key("ipinfo"):
        print_status("IPInfo", "api")
        ii = _query_ipinfo(ip)
        results.append(ii)
        if ii.success:
            try:
                info = json.loads(ii.stdout)
                org = info.get("org", "N/A")
                asn = org.split(" ")[0] if org and org.startswith("AS") else "N/A"
                parsed["IPInfo"] = {
                    "City": info.get("city", "N/A"),
                    "Region": info.get("region", "N/A"),
                    "Country": info.get("country", "N/A"),
                    "Organization": org,
                    "ASN": asn,
                    "Coordinates": info.get("loc", "N/A"),
                    "Timezone": info.get("timezone", "N/A"),
                    "Postal": info.get("postal", "N/A"),
                }
                # VPN detection from org
                org_lower = org.lower()
                for kw, provider in VPN_PROXY_SIGNATURES.items():
                    if kw in org_lower:
                        vpn_detection["IPInfo Match"] = provider
                        vpn_detection["Org"] = org
                        break
                print_status("IPInfo", "ok")
            except (json.JSONDecodeError, TypeError):
                print_status("IPInfo", "fail")
    else:
        limitations.append("IPInfo skipped (no API key)")

    # ── 7b. IPInfo Privacy Detection (paid plan gives this directly) ─
    if has_api_key("ipinfo"):
        resp = api_request(f"https://ipinfo.io/{ip}/privacy?token={get_api_key('ipinfo')}", timeout=10)
        if resp["success"] and isinstance(resp["data"], dict):
            priv = resp["data"]
            parsed["IPInfo Privacy Check"] = {
                "VPN": str(priv.get("vpn", "N/A")),
                "Proxy": str(priv.get("proxy", "N/A")),
                "Tor": str(priv.get("tor", "N/A")),
                "Relay": str(priv.get("relay", "N/A")),
                "Hosting": str(priv.get("hosting", "N/A")),
                "Service": priv.get("service", "N/A"),
            }
            if priv.get("vpn"):
                vpn_detection["IPInfo Privacy"] = "VPN Detected"
                vpn_detection["Service"] = priv.get("service", "Unknown")
            if priv.get("proxy"):
                vpn_detection["IPInfo Privacy"] = "Proxy Detected"
            if priv.get("tor"):
                vpn_detection["IPInfo Privacy"] = "Tor Exit Node"

    # ── 7c. AbuseIPDB ────────────────────────────────────────────────
    if has_api_key("abuseipdb"):
        print_status("AbuseIPDB", "api")
        ab = _query_abuseipdb(ip)
        results.append(ab)
        if ab.success:
            try:
                data = json.loads(ab.stdout)
                d = data.get("data", {})
                parsed["AbuseIPDB"] = {
                    "Abuse Score": f"{d.get('abuseConfidenceScore', 'N/A')}%",
                    "ISP": d.get("isp", "N/A"),
                    "Usage Type": d.get("usageType", "N/A"),
                    "Total Reports": str(d.get("totalReports", "N/A")),
                    "Country": d.get("countryCode", "N/A"),
                    "Domain": d.get("domain", "N/A"),
                    "Is Tor": str(d.get("isTor", False)),
                    "Is Whitelisted": str(d.get("isWhitelisted", "N/A")),
                    "Last Reported": d.get("lastReportedAt", "Never"),
                }
                # VPN/Proxy from AbuseIPDB
                usage = d.get("usageType", "").lower()
                isp = d.get("isp", "").lower()
                is_tor = d.get("isTor", False)

                if is_tor:
                    vpn_detection["AbuseIPDB"] = "Tor Exit Node"
                elif "vpn" in usage or "proxy" in usage:
                    vpn_detection["AbuseIPDB"] = f"VPN/Proxy ({d.get('usageType','')})"
                elif "data center" in usage:
                    vpn_detection["AbuseIPDB"] = f"Data Center ({d.get('usageType','')})"

                for kw, provider in VPN_PROXY_SIGNATURES.items():
                    if kw in isp:
                        vpn_detection["ISP Match"] = f"{provider} (ISP: {d.get('isp','')})"
                        break

                print_status("AbuseIPDB", "ok")
            except (json.JSONDecodeError, TypeError):
                print_status("AbuseIPDB", "fail")
    else:
        limitations.append("AbuseIPDB skipped (no API key)")

    # ── 7d. Shodan ───────────────────────────────────────────────────
    if has_api_key("shodan"):
        print_status("Shodan", "api")
        sh = _query_shodan_ip(ip)
        results.append(sh)
        if sh.success:
            try:
                data = json.loads(sh.stdout)
                parsed["Shodan Intel"] = {
                    "Organization": data.get("org", "N/A"),
                    "ISP": data.get("isp", "N/A"),
                    "OS": data.get("os", "N/A"),
                    "Open Ports": ", ".join(str(p) for p in data.get("ports", [])) or "None",
                    "Vulns": ", ".join(data.get("vulns", [])) or "None found",
                    "Country": data.get("country_name", "N/A"),
                    "City": data.get("city", "N/A"),
                    "ASN": data.get("asn", "N/A"),
                    "Hostnames": ", ".join(data.get("hostnames", [])) or "None",
                }
                tags = data.get("tags", [])
                if tags:
                    parsed["Shodan Intel"]["Tags"] = ", ".join(tags)
                    if "vpn" in tags:
                        vpn_detection["Shodan Tags"] = "VPN tagged"
                    if "proxy" in tags:
                        vpn_detection["Shodan Tags"] = "Proxy tagged"
                    if "tor" in tags:
                        vpn_detection["Shodan Tags"] = "Tor tagged"
                print_status("Shodan", "ok")
            except (json.JSONDecodeError, TypeError):
                print_status("Shodan", "fail")
    else:
        limitations.append("Shodan skipped (no API key)")

    # ── Compile VPN/Proxy verdict ────────────────────────────────────
    vpn_flags = {k: v for k, v in vpn_detection.items() if k != "IP" and k != "Org"}
    if vpn_flags:
        parsed["🔍 VPN/Proxy/Tor Detection"] = vpn_detection
    else:
        parsed["🔍 VPN/Proxy/Tor Detection"] = {
            "IP": ip,
            "Verdict": "No VPN/Proxy/Tor indicators found",
            "Note": "Based on available API data — not 100% conclusive",
        }

    # ═══════════════════════════════════════════════════════════════════
    # 8. REVERSE IP (other domains on this IP)
    # ═══════════════════════════════════════════════════════════════════
    print_status("Reverse-IP", "api")
    rev = _reverse_ip_lookup(ip)
    results.append(rev)
    if rev.success:
        try:
            domains = json.loads(rev.stdout)
            if domains:
                parsed["Domains Hosted on this IP"] = domains[:30]
            print_status("Reverse-IP", "ok")
        except (json.JSONDecodeError, TypeError):
            print_status("Reverse-IP", "fail")
    else:
        print_status("Reverse-IP", "fail")

    # ═══════════════════════════════════════════════════════════════════
    # CROSS-VERIFICATION
    # ═══════════════════════════════════════════════════════════════════
    verifications = _cross_verify(parsed, vpn_detection)

    if not limitations:
        limitations.append("All tools executed successfully")

    # ═══════════════════════════════════════════════════════════════════
    # BUILD REPORT
    # ═══════════════════════════════════════════════════════════════════
    header = format_header("IP Address", ip, mode)
    summary = format_execution_summary(results)
    raw = format_raw_output(results)
    parsed_fmt = format_parsed_data(parsed)
    verify_fmt = format_verification(verifications)
    limit_fmt = format_limitations(limitations)
    report = build_full_report(header, summary, raw, parsed_fmt, verify_fmt, limit_fmt)

    txt_path = save_report(report, "ip", ip)
    json_data = {
        "target_type": "ip", "target": ip, "mode": mode,
        "parsed_data": {k: v if not isinstance(v, set) else list(v) for k, v in parsed.items()},
        "tool_results": [{"tool": r.tool_name, "success": r.success, "error": r.error_msg} for r in results],
        "verifications": [{"icon": i, "msg": m} for i, m in verifications],
        "limitations": limitations,
    }
    json_path = save_json_report(json_data, "ip", ip)

    print(f"\n  {C.GREEN}[+]{C.RESET} Report saved: {C.BOLD}{txt_path}{C.RESET}")
    print(f"  {C.GREEN}[+]{C.RESET} JSON saved:   {C.BOLD}{json_path}{C.RESET}")
    return report


# ═══════════════════════════════════════════════════════════════════════════════
# PARSERS
# ═══════════════════════════════════════════════════════════════════════════════

def _parse_ip_whois(output):
    data = {}
    patterns = {
        "Network Name": r'(?:netname|NetName):\s*(.+)',
        "Network Range": r'(?:NetRange|inetnum):\s*(.+)',
        "Organization": r'(?:org-name|OrgName|Organisation):\s*(.+)',
        "Org Address": r'(?:Address|OrgAddress):\s*(.+)',
        "CIDR": r'CIDR:\s*(.+)',
        "WHOIS Country": r'(?:Country|country):\s*(\S+)',
        "Org Abuse Email": r'(?:OrgAbuseEmail|abuse-mailbox):\s*(\S+)',
        "Org Abuse Phone": r'OrgAbusePhone:\s*(.+)',
        "Org Tech Email": r'OrgTechEmail:\s*(\S+)',
        "Net Type": r'NetType:\s*(.+)',
        "Org ID": r'OrgId:\s*(\S+)',
        "Registration Date": r'RegDate:\s*(.+)',
    }
    for label, pattern in patterns.items():
        m = re.search(pattern, output, re.IGNORECASE)
        if m:
            data[label] = m.group(1).strip()
    # ASN — validate format
    asn_match = re.search(r'(?:OriginAS|origin):\s*(AS\d+)', output, re.IGNORECASE)
    if asn_match:
        data["ASN"] = asn_match.group(1)
    return data


def _query_rdap_ip(ip):
    resp = api_request(f"https://rdap.org/ip/{ip}", timeout=15)
    if resp["success"]:
        return ToolResult("rdap", True, stdout=json.dumps(resp["data"], indent=2))
    return ToolResult("rdap", False, error_msg=resp.get("error", "Failed"))


def _parse_rdap_ip(data):
    result = {}
    result["RDAP Name"] = data.get("name", "N/A")
    result["RDAP Handle"] = data.get("handle", "N/A")
    result["RDAP Type"] = data.get("type", "N/A")
    result["RDAP Status"] = ", ".join(data.get("status", []))
    cidr = data.get("cidr0_cidrs", [])
    if cidr:
        result["RDAP CIDR"] = ", ".join(f"{c.get('v4prefix','')}/{c.get('length','')}" for c in cidr if c.get("v4prefix"))
    for event in data.get("events", []):
        action = event.get("eventAction", "")
        date = event.get("eventDate", "")
        if action and date:
            result[f"RDAP {action.replace('_',' ').title()}"] = date
    for entity in data.get("entities", []):
        roles = entity.get("roles", [])
        role = roles[0].title() if roles else "Contact"
        vcard = entity.get("vcardArray", [None, []])
        if isinstance(vcard, list) and len(vcard) > 1:
            for item in vcard[1]:
                if isinstance(item, list) and len(item) >= 4:
                    if item[0] == "fn" and item[3]:
                        result[f"RDAP {role} Name"] = str(item[3])
                    elif item[0] == "email" and item[3]:
                        result[f"RDAP {role} Email"] = str(item[3])
                    elif item[0] == "tel" and item[3]:
                        result[f"RDAP {role} Phone"] = str(item[3])
                    elif item[0] == "adr" and item[3]:
                        if isinstance(item[3], list):
                            addr = ", ".join(str(v) for v in item[3] if v)
                            if addr:
                                result[f"RDAP {role} Address"] = addr
    return result


def _parse_nmap(output):
    ports = []
    for line in output.split('\n'):
        m = re.match(r'\s*(\d+/\w+)\s+(open|filtered)\s+(.*)', line)
        if m:
            ports.append(f"{m.group(1)} {m.group(2)} {m.group(3).strip()}")
    return ports if ports else ["No open ports found"]

def _query_shodan_ip(ip):
    key = get_api_key("shodan")
    resp = api_request(f"https://api.shodan.io/shodan/host/{ip}?key={key}")
    if resp["success"]:
        return ToolResult("shodan-api", True, stdout=json.dumps(resp["data"], indent=2))
    return ToolResult("shodan-api", False, error_msg=resp.get("error","Failed"))

def _query_ipinfo(ip):
    resp = api_request(f"https://ipinfo.io/{ip}?token={get_api_key('ipinfo')}")
    if resp["success"]:
        return ToolResult("ipinfo-api", True, stdout=json.dumps(resp["data"], indent=2))
    return ToolResult("ipinfo-api", False, error_msg=resp.get("error","Failed"))

def _query_abuseipdb(ip):
    resp = api_request(f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90",
                       headers={"Key": get_api_key("abuseipdb"), "Accept": "application/json"})
    if resp["success"]:
        return ToolResult("abuseipdb-api", True, stdout=json.dumps(resp["data"], indent=2))
    return ToolResult("abuseipdb-api", False, error_msg=resp.get("error","Failed"))

def _reverse_ip_lookup(ip):
    resp = api_request(f"https://api.hackertarget.com/reverseiplookup/?q={ip}", timeout=15)
    if resp["success"]:
        data = resp["data"]
        if isinstance(data, str):
            domains = [d.strip() for d in data.split('\n') if d.strip() and 'error' not in d.lower()]
            if domains:
                return ToolResult(f"reverse-ip", True, stdout=json.dumps(domains))
    return ToolResult(f"reverse-ip", False, error_msg=resp.get("error","Failed"))


def _cross_verify(parsed, vpn_detection):
    checks = []
    # Country normalization
    country_map = {}
    for key, value in parsed.items():
        if isinstance(value, dict):
            for k2, v2 in value.items():
                if "country" in k2.lower() and v2 and str(v2) != "N/A":
                    country_map[f"{key}.{k2}"] = normalize_country(str(v2))
        elif isinstance(value, str) and "country" in key.lower():
            country_map[key] = normalize_country(value)
    unique = set(country_map.values()) - {""}
    if len(unique) == 1:
        checks.append(("✔", f"Country consistent: {unique.pop()}"))
    elif len(unique) > 1:
        org = parsed.get("Organization", "").lower()
        is_cloud = any(kw in org for kw in ["microsoft","amazon","google","cloudflare","akamai"])
        if is_cloud:
            checks.append(("⚠", f"Country differs: {unique} — normal for cloud IPs (WHOIS=HQ, GeoIP=server)"))
        else:
            checks.append(("⚠", f"Country discrepancy: {unique}"))
    # PTR
    if parsed.get("Reverse DNS (PTR)") or parsed.get("PTR Records"):
        checks.append(("✔", "Reverse DNS resolved"))
    else:
        checks.append(("⚠", "No reverse DNS / PTR record"))
    # Org
    if parsed.get("Organization"):
        checks.append(("✔", f"Network: {parsed['Organization']}"))
    # ASN
    asn_vals = set()
    if parsed.get("ASN"):
        asn_vals.add(parsed["ASN"])
    ii = parsed.get("IPInfo", {})
    if isinstance(ii, dict) and ii.get("ASN","N/A") != "N/A":
        asn_vals.add(ii["ASN"])
    if len(asn_vals) == 1:
        checks.append(("✔", f"ASN verified: {asn_vals.pop()}"))
    elif len(asn_vals) > 1:
        checks.append(("⚠", f"ASN discrepancy: {asn_vals}"))
    # VPN verdict
    flags = {k: v for k, v in vpn_detection.items() if k != "IP" and k != "Org"}
    if flags:
        checks.append(("⚠", f"VPN/Proxy/Tor indicators: {', '.join(f'{k}={v}' for k,v in flags.items())}"))
    else:
        checks.append(("✔", "No VPN/Proxy/Tor indicators detected"))

    if not checks:
        checks.append(("⚠", "Insufficient data"))
    return checks
