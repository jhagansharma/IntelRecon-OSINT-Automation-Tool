"""
Domain OSINT Module — Full reconnaissance with WHOIS, RDAP, DNS,
certificate transparency, VPN/proxy detection, and API enrichment.
"""

import re
import json
import urllib.request
from config.settings import (
    check_tool, has_api_key, get_api_key,
    TOOL_TIMEOUT, NMAP_TIMEOUT, DNS_ENUM_TIMEOUT
)
from utils.helpers import (
    run_tool, api_request, ToolResult, C,
    print_status, is_valid_ip,
    format_header, format_execution_summary, format_raw_output,
    format_parsed_data, format_verification, format_limitations,
    build_full_report, save_report, save_json_report,
    is_valid_domain, sanitize_input
)
from utils.signatures import VPN_PROXY_SIGNATURES


def investigate(domain: str, active: bool = False) -> str:
    domain = sanitize_input(domain).lower().strip()
    if not is_valid_domain(domain):
        return f"{C.RED}[!] Invalid domain: {domain}{C.RESET}"

    mode = "Passive + Active" if active else "Passive"
    results, parsed, verifications, limitations = [], {}, [], []

    print(f"\n{C.BOLD}{C.CYAN}[*] Starting Domain OSINT for: {C.GREEN}{domain}{C.RESET}")
    print(f"{C.DIM}    Mode: {mode}{C.RESET}\n")

    # ═══════════════════════════════════════════════════════════════════
    # 1. WHOIS (Full extraction)
    # ═══════════════════════════════════════════════════════════════════
    if check_tool("whois"):
        r = run_tool(["whois", domain], tool_name="whois")
        results.append(r)
        if r.success:
            whois_data, privacy_info = _parse_whois_full(r.stdout)
            parsed.update(whois_data)
            if privacy_info:
                parsed["Privacy/Proxy Detection"] = privacy_info
    else:
        results.append(ToolResult("whois", False, error_msg="Not installed"))

    # ═══════════════════════════════════════════════════════════════════
    # 2. RDAP (Modern WHOIS — structured JSON, often more data)
    # ═══════════════════════════════════════════════════════════════════
    print_status("RDAP", "api")
    rdap = _query_rdap(domain)
    results.append(rdap)
    if rdap.success:
        try:
            rdap_data = json.loads(rdap.stdout)
            rdap_parsed = _parse_rdap(rdap_data)
            if rdap_parsed:
                parsed["RDAP Data"] = rdap_parsed
            print_status("RDAP", "ok")
        except (json.JSONDecodeError, TypeError):
            print_status("RDAP", "fail")
    else:
        print_status("RDAP", "fail")

    # ═══════════════════════════════════════════════════════════════════
    # 3. DNS RECORDS (A, AAAA, NS, MX, TXT/SPF, DMARC, SOA, CNAME)
    # ═══════════════════════════════════════════════════════════════════
    resolved_ips = []
    if check_tool("dig"):
        for rtype, label in [("A","dig-A"),("AAAA","dig-AAAA"),("NS","dig-NS"),
                              ("MX","dig-MX"),("SOA","dig-SOA"),("CNAME","dig-CNAME")]:
            r = run_tool(["dig", domain, rtype, "+short"], tool_name=label)
            results.append(r)
            if r.success and r.stdout.strip():
                records = [rec.strip() for rec in r.stdout.strip().split('\n') if rec.strip()]
                if records:
                    parsed[f"DNS {rtype} Records"] = records
                    if rtype == "A":
                        resolved_ips = [ip for ip in records if is_valid_ip(ip)]

        # TXT (SPF)
        r_txt = run_tool(["dig", domain, "TXT", "+short"], tool_name="dig-TXT")
        results.append(r_txt)
        if r_txt.success and r_txt.stdout.strip():
            txt_records = r_txt.stdout.strip().split('\n')
            spf = [t.strip('"') for t in txt_records if 'spf' in t.lower()]
            other_txt = [t.strip('"') for t in txt_records if 'spf' not in t.lower() and t.strip()]
            if spf:
                parsed["SPF Record"] = spf[0]
            if other_txt:
                parsed["TXT Records"] = other_txt[:10]

        # DMARC
        r_dmarc = run_tool(["dig", f"_dmarc.{domain}", "TXT", "+short"], tool_name="dig-DMARC")
        results.append(r_dmarc)
        if r_dmarc.success and r_dmarc.stdout.strip():
            dmarc = [l.strip('"') for l in r_dmarc.stdout.split('\n') if 'dmarc' in l.lower()]
            if dmarc:
                parsed["DMARC Record"] = dmarc[0]
    else:
        results.append(ToolResult("dig", False, error_msg="Not installed"))

    # ── HOST ─────────────────────────────────────────────────────────
    if check_tool("host"):
        r = run_tool(["host", domain], tool_name="host")
        results.append(r)
        if r.success:
            ips = re.findall(r'has address (\d+\.\d+\.\d+\.\d+)', r.stdout)
            if ips and not resolved_ips:
                resolved_ips = ips
                parsed["Resolved IPs (host)"] = ips

    # ═══════════════════════════════════════════════════════════════════
    # 4. VPN / PROXY / CDN DETECTION (for each resolved IP)
    # ═══════════════════════════════════════════════════════════════════
    if resolved_ips:
        parsed["Resolved IPs"] = resolved_ips
        for ip in resolved_ips[:3]:  # Check up to 3 IPs
            vpn_info = _detect_vpn_proxy_cdn(ip)
            if vpn_info:
                parsed[f"VPN/Proxy/CDN Detection ({ip})"] = vpn_info

    # ═══════════════════════════════════════════════════════════════════
    # 5. DNS ENUMERATION TOOLS
    # ═══════════════════════════════════════════════════════════════════
    if check_tool("dnsenum"):
        r = run_tool(["dnsenum", "--noreverse", "--nocolor", domain],
                     timeout=DNS_ENUM_TIMEOUT, tool_name="dnsenum")
        results.append(r)
    else:
        results.append(ToolResult("dnsenum", False, error_msg="Not installed"))

    if check_tool("dnsrecon"):
        r = run_tool(["dnsrecon", "-d", domain, "-t", "std"],
                     timeout=DNS_ENUM_TIMEOUT, tool_name="dnsrecon")
        results.append(r)

    # ═══════════════════════════════════════════════════════════════════
    # 6. AMASS (Subdomain discovery)
    # ═══════════════════════════════════════════════════════════════════
    if check_tool("amass"):
        r = run_tool(["amass", "enum", "-passive", "-d", domain],
                     timeout=300, tool_name="amass-passive")
        results.append(r)
        if r.success and r.stdout.strip():
            subs = sorted(set(s.strip() for s in r.stdout.strip().split('\n') if s.strip()))
            if subs:
                parsed["Subdomains (amass)"] = subs[:50]
                if len(subs) > 50:
                    limitations.append(f"amass found {len(subs)} subdomains; showing 50")
        elif not r.success:
            limitations.append(f"amass: {r.error_msg}")

    # ═══════════════════════════════════════════════════════════════════
    # 7. CERTIFICATE TRANSPARENCY (crt.sh)
    # ═══════════════════════════════════════════════════════════════════
    print_status("crt.sh", "api")
    crt = _query_crtsh(domain)
    results.append(crt)
    if crt.success and crt.stdout:
        try:
            crt_data = json.loads(crt.stdout)
            all_names = set()
            for entry in crt_data:
                for name in entry.get("name_value", "").split('\n'):
                    name = name.strip().lower()
                    if name and '*' not in name:
                        all_names.add(name)
            if all_names:
                parsed["Certificate Subdomains (crt.sh)"] = sorted(all_names)[:40]
            print_status("crt.sh", "ok")
        except (json.JSONDecodeError, TypeError):
            print_status("crt.sh", "fail")

    # ═══════════════════════════════════════════════════════════════════
    # 8. REVERSE IP LOOKUP (other domains on same server)
    # ═══════════════════════════════════════════════════════════════════
    if resolved_ips:
        for ip in resolved_ips[:2]:
            print_status(f"Reverse-IP ({ip})", "api")
            rev = _reverse_ip_lookup(ip)
            results.append(rev)
            if rev.success:
                try:
                    domains_on_ip = json.loads(rev.stdout)
                    if domains_on_ip:
                        parsed[f"Other Domains on {ip}"] = domains_on_ip[:30]
                    print_status(f"Reverse-IP ({ip})", "ok")
                except (json.JSONDecodeError, TypeError):
                    print_status(f"Reverse-IP ({ip})", "fail")

    # ═══════════════════════════════════════════════════════════════════
    # 9. WHATWEB / SSLSCAN
    # ═══════════════════════════════════════════════════════════════════
    if check_tool("whatweb"):
        r = run_tool(["whatweb", "-q", "--color=never", f"https://{domain}"], tool_name="whatweb")
        if not r.success or not r.stdout.strip():
            r = run_tool(["whatweb", "-q", "--color=never", f"http://{domain}"], tool_name="whatweb-http")
        results.append(r)
        if r.success and r.stdout.strip():
            parsed["Web Technologies"] = r.stdout.strip()

    if check_tool("sslscan"):
        r = run_tool(["sslscan", "--no-colour", domain], tool_name="sslscan")
        results.append(r)
        if r.success:
            parsed.update(_parse_sslscan(r.stdout))

    # ═══════════════════════════════════════════════════════════════════
    # 10. ACTIVE SCANNING (nmap — only if user confirms)
    # ═══════════════════════════════════════════════════════════════════
    if active and check_tool("nmap"):
        r = run_tool(["nmap", "-sV", "-Pn", "--top-ports", "100", domain],
                     timeout=NMAP_TIMEOUT, tool_name="nmap")
        results.append(r)
        if r.success:
            parsed["Open Ports (nmap)"] = _parse_nmap_ports(r.stdout)
    elif not active:
        limitations.append("Active scanning skipped (passive mode)")

    # ═══════════════════════════════════════════════════════════════════
    # 11. API ENRICHMENT
    # ═══════════════════════════════════════════════════════════════════
    # VirusTotal
    if has_api_key("virustotal"):
        print_status("VirusTotal", "api")
        vt = _query_virustotal(domain)
        results.append(vt)
        if vt.success:
            try:
                vt_data = json.loads(vt.stdout)
                stats = vt_data.get("last_analysis_stats", {})
                parsed["VirusTotal"] = {
                    "Reputation Score": str(vt_data.get("reputation", "N/A")),
                    "Malicious": str(stats.get("malicious", 0)),
                    "Suspicious": str(stats.get("suspicious", 0)),
                    "Harmless": str(stats.get("harmless", 0)),
                    "Undetected": str(stats.get("undetected", 0)),
                }
                cats = vt_data.get("categories", {})
                if cats:
                    parsed["VT Categories"] = list(cats.values())[:5]
                print_status("VirusTotal", "ok")
            except (json.JSONDecodeError, TypeError):
                print_status("VirusTotal", "fail")
        else:
            limitations.append(f"VirusTotal: {vt.error_msg}")
    else:
        limitations.append("VirusTotal skipped (no API key)")

    # Shodan
    if has_api_key("shodan"):
        print_status("Shodan", "api")
        sh = _query_shodan_domain(domain)
        results.append(sh)
        if sh.success:
            try:
                sh_data = json.loads(sh.stdout)
                subs = sh_data.get("subdomains", [])
                parsed["Shodan"] = {
                    "Subdomains Found": str(len(subs)),
                }
                if subs:
                    parsed["Shodan Subdomains"] = subs[:20]
                print_status("Shodan", "ok")
            except (json.JSONDecodeError, TypeError):
                print_status("Shodan", "fail")
        else:
            limitations.append(f"Shodan: {sh.error_msg}")
    else:
        limitations.append("Shodan skipped (no API key)")

    # SecurityTrails (historical DNS + WHOIS)
    if has_api_key("securitytrails"):
        print_status("SecurityTrails", "api")
        st = _query_securitytrails(domain)
        results.append(st)
        if st.success:
            try:
                st_data = json.loads(st.stdout)
                parsed["SecurityTrails"] = st_data
                print_status("SecurityTrails", "ok")
            except (json.JSONDecodeError, TypeError):
                print_status("SecurityTrails", "fail")
        else:
            limitations.append(f"SecurityTrails: {st.error_msg}")
    else:
        limitations.append("SecurityTrails skipped (no API key)")

    # ═══════════════════════════════════════════════════════════════════
    # 12. SUBDOMAIN VPN/PROXY CHECK
    # ═══════════════════════════════════════════════════════════════════
    all_subdomains = set()
    for key in ["Subdomains (amass)", "Certificate Subdomains (crt.sh)", "Shodan Subdomains"]:
        vals = parsed.get(key, [])
        if isinstance(vals, list):
            all_subdomains.update(vals)

    if all_subdomains and check_tool("dig"):
        sub_vpn_results = {}
        checked = 0
        for sub in sorted(all_subdomains):
            if checked >= 10:
                break
            if sub == domain:
                continue
            r_sub = run_tool(["dig", sub, "A", "+short"], tool_name=f"dig-sub-{sub}")
            if r_sub.success and r_sub.stdout.strip():
                sub_ips = [ip.strip() for ip in r_sub.stdout.strip().split('\n')
                           if is_valid_ip(ip.strip())]
                for sip in sub_ips[:1]:
                    vpn = _detect_vpn_proxy_cdn(sip)
                    if vpn.get("Type") and vpn["Type"] != "Clean / Unknown":
                        sub_vpn_results[sub] = {
                            "IP": sip,
                            "Detection": vpn.get("Type", ""),
                            "Provider": vpn.get("Provider", ""),
                        }
                checked += 1

        if sub_vpn_results:
            parsed["Subdomain VPN/Proxy/CDN Detections"] = sub_vpn_results

    # ═══════════════════════════════════════════════════════════════════
    # CROSS-VERIFICATION
    # ═══════════════════════════════════════════════════════════════════
    verifications = _cross_verify(parsed)

    if not limitations:
        limitations.append("All tools executed successfully")

    # ═══════════════════════════════════════════════════════════════════
    # BUILD REPORT
    # ═══════════════════════════════════════════════════════════════════
    header = format_header("Domain", domain, mode)
    summary = format_execution_summary(results)
    raw = format_raw_output(results)
    parsed_fmt = format_parsed_data(parsed)
    verify_fmt = format_verification(verifications)
    limit_fmt = format_limitations(limitations)
    report = build_full_report(header, summary, raw, parsed_fmt, verify_fmt, limit_fmt)

    txt_path = save_report(report, "domain", domain)
    json_data = {
        "target_type": "domain", "target": domain, "mode": mode,
        "parsed_data": _serialize(parsed),
        "tool_results": [{"tool": r.tool_name, "success": r.success, "error": r.error_msg} for r in results],
        "verifications": [{"icon": i, "msg": m} for i, m in verifications],
        "limitations": limitations,
    }
    json_path = save_json_report(json_data, "domain", domain)

    print(f"\n  {C.GREEN}[+]{C.RESET} Report saved: {C.BOLD}{txt_path}{C.RESET}")
    print(f"  {C.GREEN}[+]{C.RESET} JSON saved:   {C.BOLD}{json_path}{C.RESET}")
    return report


# ═══════════════════════════════════════════════════════════════════════════════
# WHOIS PARSER — FULL EXTRACTION
# ═══════════════════════════════════════════════════════════════════════════════

def _parse_whois_full(output: str) -> tuple:
    """
    Extract ALL WHOIS fields. Returns (data_dict, privacy_info_dict).
    Redacted values are marked with 🔒 prefix. No guidance, just data.
    """
    data = {}
    redacted_count = 0

    all_patterns = {
        # Registrar
        "Registrar": r'Registrar:\s*(.+)',
        "Registrar WHOIS Server": r'Registrar WHOIS Server:\s*(.+)',
        "Registrar URL": r'Registrar URL:\s*(.+)',
        "Registrar IANA ID": r'Registrar IANA ID:\s*(.+)',
        "Registrar Abuse Email": r'Registrar Abuse Contact Email:\s*(.+)',
        "Registrar Abuse Phone": r'Registrar Abuse Contact Phone:\s*(.+)',
        "Reseller": r'Reseller:\s*(.+)',
        # Dates
        "Creation Date": r'Creation Date:\s*(.+)',
        "Expiry Date": r'(?:Registry Expiry|Registrar Registration Expiration|Expiration) Date:\s*(.+)',
        "Updated Date": r'Updated Date:\s*(.+)',
        # Registry
        "Registry Domain ID": r'Registry Domain ID:\s*(.+)',
        "DNSSEC": r'DNSSEC:\s*(.+)',
        # Registrant
        "Registrant Name": r'Registrant Name:\s*(.+)',
        "Registrant Organization": r'Registrant Organi[sz]ation:\s*(.+)',
        "Registrant Street": r'Registrant Street:\s*(.+)',
        "Registrant City": r'Registrant City:\s*(.+)',
        "Registrant State": r'Registrant State/Province:\s*(.+)',
        "Registrant Postal Code": r'Registrant Postal Code:\s*(.+)',
        "Registrant Country": r'Registrant Country:\s*(.+)',
        "Registrant Phone": r'Registrant Phone:\s*(.+)',
        "Registrant Phone Ext": r'Registrant Phone Ext:\s*(.+)',
        "Registrant Fax": r'Registrant Fax:\s*(.+)',
        "Registrant Email": r'Registrant Email:\s*(.+)',
        # Admin
        "Admin Name": r'Admin Name:\s*(.+)',
        "Admin Organization": r'Admin Organi[sz]ation:\s*(.+)',
        "Admin Street": r'Admin Street:\s*(.+)',
        "Admin City": r'Admin City:\s*(.+)',
        "Admin State": r'Admin State/Province:\s*(.+)',
        "Admin Postal Code": r'Admin Postal Code:\s*(.+)',
        "Admin Country": r'Admin Country:\s*(.+)',
        "Admin Phone": r'Admin Phone:\s*(.+)',
        "Admin Email": r'Admin Email:\s*(.+)',
        # Tech
        "Tech Name": r'Tech Name:\s*(.+)',
        "Tech Organization": r'Tech Organi[sz]ation:\s*(.+)',
        "Tech Street": r'Tech Street:\s*(.+)',
        "Tech City": r'Tech City:\s*(.+)',
        "Tech State": r'Tech State/Province:\s*(.+)',
        "Tech Country": r'Tech Country:\s*(.+)',
        "Tech Phone": r'Tech Phone:\s*(.+)',
        "Tech Email": r'Tech Email:\s*(.+)',
    }

    for label, pattern in all_patterns.items():
        m = re.search(pattern, output, re.IGNORECASE)
        if m:
            value = m.group(1).strip()
            if _is_redacted(value):
                data[label] = f"🔒 {value}"
                redacted_count += 1
            elif value:
                data[label] = value

    # Domain statuses
    statuses = re.findall(r'Domain Status:\s*(.+)', output, re.IGNORECASE)
    if statuses:
        data["Domain Status"] = [s.strip() for s in statuses]

    # Name servers
    ns = re.findall(r'Name Server:\s*(\S+)', output, re.IGNORECASE)
    if ns:
        data["Name Servers (WHOIS)"] = sorted(set(n.lower().rstrip('.') for n in ns))

    # Privacy proxy detection
    privacy_info = {}
    proxy_keywords = [
        ("withheld for privacy", "Withheld for Privacy ehf (Iceland)"),
        ("whoisguard", "WhoisGuard (Namecheap)"),
        ("domains by proxy", "Domains By Proxy (GoDaddy)"),
        ("domainsbyproxy", "Domains By Proxy (GoDaddy)"),
        ("contact privacy", "Contact Privacy Inc."),
        ("privacyguardian", "PrivacyGuardian.org"),
        ("identity protect", "Identity Protection Service"),
        ("perfect privacy", "Perfect Privacy LLC"),
        ("redacted for privacy", "Registry Privacy Service"),
        ("privacy service provided by", "Registrar Privacy Service"),
    ]
    output_lower = output.lower()
    for keyword, service_name in proxy_keywords:
        if keyword in output_lower:
            privacy_info["Proxy Service"] = service_name
            break

    if redacted_count > 0:
        privacy_info["Redacted Fields Count"] = str(redacted_count)
        privacy_info["Status"] = "ACTIVE" if privacy_info.get("Proxy Service") else "PARTIAL"

    # Extract proxy contact email if visible
    proxy_email = re.search(r'[\w.]+\.protect@withheldforprivacy\.com', output)
    if proxy_email:
        privacy_info["Proxy Contact Email"] = proxy_email.group(0)
    proxy_email2 = re.search(r'[\w.]+@domainsbyproxy\.com', output)
    if proxy_email2:
        privacy_info["Proxy Contact Email"] = proxy_email2.group(0)

    return data, privacy_info


def _is_redacted(value: str) -> bool:
    redacted_terms = ['redacted', 'data protected', 'not disclosed',
                      'statutory masking', 'non-public', 'gdpr masked',
                      'privacy', 'withheld', 'not available']
    val_lower = value.lower().strip()
    return any(term in val_lower for term in redacted_terms)


# ═══════════════════════════════════════════════════════════════════════════════
# RDAP (MODERN WHOIS REPLACEMENT)
# ═══════════════════════════════════════════════════════════════════════════════

def _query_rdap(domain: str) -> ToolResult:
    """Query RDAP — the IETF replacement for WHOIS. Returns structured JSON."""
    # First get the RDAP server for the TLD
    tld = domain.split('.')[-1]
    bootstrap_url = f"https://rdap.org/domain/{domain}"
    resp = api_request(bootstrap_url, timeout=15)
    if resp["success"]:
        return ToolResult("rdap", True, stdout=json.dumps(resp["data"], indent=2))
    # Fallback to direct registrar RDAP
    fallback = f"https://rdap.verisign.com/com/v1/domain/{domain}"
    resp2 = api_request(fallback, timeout=15)
    if resp2["success"]:
        return ToolResult("rdap", True, stdout=json.dumps(resp2["data"], indent=2))
    return ToolResult("rdap", False, error_msg=resp.get("error", "RDAP lookup failed"))


def _parse_rdap(data: dict) -> dict:
    """Extract useful fields from RDAP response."""
    result = {}
    result["RDAP Status"] = ", ".join(data.get("status", []))
    result["RDAP Handle"] = data.get("handle", "N/A")

    # Events (dates)
    for event in data.get("events", []):
        action = event.get("eventAction", "")
        date = event.get("eventDate", "")
        if action == "registration":
            result["RDAP Registration Date"] = date
        elif action == "expiration":
            result["RDAP Expiration Date"] = date
        elif action == "last changed":
            result["RDAP Last Changed"] = date

    # Entities (contacts — registrant, admin, tech, registrar)
    for entity in data.get("entities", []):
        roles = entity.get("roles", [])
        role_name = roles[0].title() if roles else "Unknown"

        vcard = entity.get("vcardArray", [None, []])
        if isinstance(vcard, list) and len(vcard) > 1:
            for item in vcard[1]:
                if isinstance(item, list) and len(item) >= 4:
                    field_type = item[0]
                    field_value = item[3] if len(item) > 3 else ""
                    if field_type == "fn" and field_value:
                        result[f"RDAP {role_name} Name"] = str(field_value)
                    elif field_type == "org" and field_value:
                        result[f"RDAP {role_name} Org"] = str(field_value)
                    elif field_type == "adr" and field_value:
                        if isinstance(field_value, list):
                            addr = ", ".join(str(v) for v in field_value if v)
                            if addr:
                                result[f"RDAP {role_name} Address"] = addr
                    elif field_type == "tel" and field_value:
                        result[f"RDAP {role_name} Phone"] = str(field_value)
                    elif field_type == "email" and field_value:
                        result[f"RDAP {role_name} Email"] = str(field_value)

        # Nested entities (e.g. abuse contact under registrar)
        for sub_entity in entity.get("entities", []):
            sub_roles = sub_entity.get("roles", [])
            sub_vcard = sub_entity.get("vcardArray", [None, []])
            if isinstance(sub_vcard, list) and len(sub_vcard) > 1:
                for item in sub_vcard[1]:
                    if isinstance(item, list) and len(item) >= 4:
                        if item[0] == "email":
                            result[f"RDAP {role_name} Abuse Email"] = str(item[3])
                        elif item[0] == "tel":
                            result[f"RDAP {role_name} Abuse Phone"] = str(item[3])

    # Nameservers from RDAP
    ns_list = []
    for ns in data.get("nameservers", []):
        ns_name = ns.get("ldhName", "")
        if ns_name:
            ns_list.append(ns_name.lower())
    if ns_list:
        result["RDAP Nameservers"] = ns_list

    return result


# ═══════════════════════════════════════════════════════════════════════════════
# VPN / PROXY / CDN DETECTION
# ═══════════════════════════════════════════════════════════════════════════════

def _detect_vpn_proxy_cdn(ip: str) -> dict:
    """Detect if an IP belongs to a VPN, proxy, CDN, or hosting provider."""
    detection = {"IP": ip, "Type": "Clean / Unknown", "Provider": ""}

    # Method 1: IPInfo (if available) — check org/hosting/privacy fields
    if has_api_key("ipinfo"):
        resp = api_request(f"https://ipinfo.io/{ip}?token={get_api_key('ipinfo')}", timeout=10)
        if resp["success"]:
            data = resp["data"]
            org = data.get("org", "").lower()
            # Check against known signatures
            for keyword, provider in VPN_PROXY_SIGNATURES.items():
                if keyword in org:
                    detection["Type"] = "VPN/Proxy/CDN/Cloud"
                    detection["Provider"] = provider
                    detection["Org"] = data.get("org", "")
                    detection["Location"] = f"{data.get('city','')}, {data.get('region','')}, {data.get('country','')}"
                    return detection
            detection["Org"] = data.get("org", "")
            detection["Location"] = f"{data.get('city','')}, {data.get('region','')}, {data.get('country','')}"

    # Method 2: AbuseIPDB (if available) — usageType field
    if has_api_key("abuseipdb"):
        resp = api_request(
            f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90",
            headers={"Key": get_api_key("abuseipdb"), "Accept": "application/json"},
            timeout=10
        )
        if resp["success"]:
            d = resp["data"].get("data", {})
            usage = d.get("usageType", "").lower()
            is_tor = d.get("isTor", False)
            abuse_score = d.get("abuseConfidenceScore", 0)
            isp = d.get("isp", "").lower()

            if is_tor:
                detection["Type"] = "Tor Exit Node"
                detection["Provider"] = "Tor Network"
            elif any(kw in usage for kw in ["vpn", "proxy"]):
                detection["Type"] = "VPN/Proxy"
                detection["Usage Type"] = d.get("usageType", "")
            elif "data center" in usage or "web hosting" in usage:
                detection["Type"] = "Data Center / Hosting"
                detection["Usage Type"] = d.get("usageType", "")

            # Check ISP against VPN signatures
            for keyword, provider in VPN_PROXY_SIGNATURES.items():
                if keyword in isp:
                    detection["Type"] = "VPN/Proxy/CDN/Cloud"
                    detection["Provider"] = provider
                    break

            detection["ISP"] = d.get("isp", "")
            detection["Abuse Score"] = f"{abuse_score}%"
            detection["Is Tor"] = str(is_tor)
            if abuse_score > 0:
                detection["Total Abuse Reports"] = str(d.get("totalReports", 0))

    # Method 3: Fallback WHOIS org check (no API needed)
    if detection["Type"] == "Clean / Unknown" and check_tool("whois"):
        r = run_tool(["whois", ip], timeout=15, tool_name=f"whois-{ip}")
        if r.success:
            org_match = re.search(r'(?:OrgName|org-name|Organisation|netname):\s*(.+)', r.stdout, re.IGNORECASE)
            if org_match:
                org = org_match.group(1).strip().lower()
                for keyword, provider in VPN_PROXY_SIGNATURES.items():
                    if keyword in org:
                        detection["Type"] = "VPN/Proxy/CDN/Cloud"
                        detection["Provider"] = provider
                        break
                detection["Org (WHOIS)"] = org_match.group(1).strip()

    return detection


# ═══════════════════════════════════════════════════════════════════════════════
# REVERSE IP LOOKUP
# ═══════════════════════════════════════════════════════════════════════════════

def _reverse_ip_lookup(ip: str) -> ToolResult:
    """Find other domains hosted on the same IP."""
    # Try HackerTarget free API
    url = f"https://api.hackertarget.com/reverseiplookup/?q={ip}"
    resp = api_request(url, timeout=15)
    if resp["success"]:
        data = resp["data"]
        if isinstance(data, str):
            domains = [d.strip() for d in data.split('\n') if d.strip() and 'error' not in d.lower()]
            if domains:
                return ToolResult(f"reverse-ip-{ip}", True, stdout=json.dumps(domains))
        elif isinstance(data, list):
            return ToolResult(f"reverse-ip-{ip}", True, stdout=json.dumps(data))
    return ToolResult(f"reverse-ip-{ip}", False, error_msg=resp.get("error", "Failed"))


# ═══════════════════════════════════════════════════════════════════════════════
# OTHER API QUERIES
# ═══════════════════════════════════════════════════════════════════════════════

def _query_crtsh(domain):
    resp = api_request(f"https://crt.sh/?q=%.{domain}&output=json", timeout=30)
    if resp["success"]:
        return ToolResult("crt.sh", True, stdout=json.dumps(resp["data"]))
    return ToolResult("crt.sh", False, error_msg=resp.get("error", "Failed"))

def _query_virustotal(domain):
    key = get_api_key("virustotal")
    resp = api_request(f"https://www.virustotal.com/api/v3/domains/{domain}", headers={"x-apikey": key})
    if resp["success"]:
        attrs = resp["data"].get("data", {}).get("attributes", {})
        return ToolResult("virustotal-api", True, stdout=json.dumps({
            "reputation": attrs.get("reputation","N/A"),
            "last_analysis_stats": attrs.get("last_analysis_stats",{}),
            "categories": attrs.get("categories",{}),
        }, indent=2))
    return ToolResult("virustotal-api", False, error_msg=resp.get("error","Failed"))

def _query_shodan_domain(domain):
    key = get_api_key("shodan")
    resp = api_request(f"https://api.shodan.io/dns/domain/{domain}?key={key}")
    if resp["success"]:
        return ToolResult("shodan-api", True, stdout=json.dumps(resp["data"], indent=2))
    return ToolResult("shodan-api", False, error_msg=resp.get("error","Failed"))

def _query_securitytrails(domain):
    key = get_api_key("securitytrails")
    resp = api_request(f"https://api.securitytrails.com/v1/domain/{domain}",
                       headers={"APIKEY": key, "Accept": "application/json"})
    if resp["success"]:
        d = resp["data"]
        summary = {}
        # Current DNS
        cur = d.get("current_dns", {})
        for rtype in ["a", "aaaa", "mx", "ns", "soa", "txt"]:
            records = cur.get(rtype, {})
            values = records.get("values", [])
            if values:
                summary[f"ST Current {rtype.upper()}"] = [v.get("ip","") or v.get("value","") or str(v) for v in values]
        # Alexa rank
        if d.get("alexa_rank"):
            summary["Alexa Rank"] = str(d["alexa_rank"])
        # Hostname
        if d.get("hostname"):
            summary["Hostname"] = d["hostname"]
        return ToolResult("securitytrails-api", True, stdout=json.dumps(summary, indent=2))
    return ToolResult("securitytrails-api", False, error_msg=resp.get("error","Failed"))


# ═══════════════════════════════════════════════════════════════════════════════
# PARSERS / HELPERS
# ═══════════════════════════════════════════════════════════════════════════════

def _parse_sslscan(output):
    data = {}
    for label, pattern in [("SSL Issuer",r'Issuer:\s*(.+)'),("SSL Subject",r'Subject:\s*(.+)'),
                            ("SSL Expiry",r'Not valid after:\s*(.+)')]:
        m = re.search(pattern, output)
        if m:
            data[label] = m.group(1).strip()
    return data

def _parse_nmap_ports(output):
    ports = []
    for line in output.split('\n'):
        m = re.match(r'\s*(\d+/\w+)\s+(open|filtered)\s+(.*)', line)
        if m:
            ports.append(f"{m.group(1)} {m.group(2)} {m.group(3).strip()}")
    return ports if ports else ["No open ports found in top 100"]

def _cross_verify(parsed):
    checks = []
    # IP consistency
    ip_sources = {k: set(v) for k, v in parsed.items() if "Resolved IP" in k and isinstance(v, list)}
    if len(ip_sources) >= 2:
        common = set.intersection(*ip_sources.values())
        if common:
            checks.append(("✔", f"IPs verified across {len(ip_sources)} sources: {', '.join(common)}"))
        else:
            checks.append(("⚠", "IP addresses differ between tools"))
    # NS
    ns_s = {k: set(v) for k, v in parsed.items() if "Name Server" in k and isinstance(v, list)}
    if len(ns_s) >= 2:
        common_ns = set.intersection(*[s for s in ns_s.values() if s])
        checks.append(("✔", "Name servers verified") if common_ns else ("⚠", "NS discrepancy"))
    if parsed.get("Registrar"):
        checks.append(("✔", f"Registrar: {parsed['Registrar']}"))
    if parsed.get("SSL Issuer"):
        checks.append(("✔", f"SSL Issuer: {parsed['SSL Issuer']}"))
    # VPN/Proxy check summary
    vpn_keys = [k for k in parsed if "VPN/Proxy/CDN" in k]
    for k in vpn_keys:
        info = parsed[k]
        if isinstance(info, dict) and info.get("Type","") != "Clean / Unknown":
            checks.append(("⚠", f"{k}: {info.get('Type','')} — {info.get('Provider','')}"))
    privacy = parsed.get("Privacy/Proxy Detection", {})
    if privacy.get("Status"):
        checks.append(("⚠", f"WHOIS Privacy: {privacy.get('Status','')} — {privacy.get('Proxy Service','Unknown')}"))
    if not checks:
        checks.append(("⚠", "Insufficient data for cross-verification"))
    return checks

def _serialize(parsed):
    return {k: list(v) if isinstance(v, set) else v for k, v in parsed.items()}
