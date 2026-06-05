"""
Social Media / Username OSINT Module — Username enumeration and presence detection.
"""

import re
import json
from config.settings import check_tool, has_api_key, get_api_key, TOOL_TIMEOUT
from utils.helpers import (
    run_tool, api_request, ToolResult, C,
    print_status, url_encode_username, is_valid_username,
    format_header, format_execution_summary, format_raw_output,
    format_parsed_data, format_verification, format_limitations,
    build_full_report, save_report, save_json_report, sanitize_input
)


def investigate(username: str) -> str:
    username = sanitize_input(username).strip()

    # FIX: Validate username and warn about spaces
    valid, username, warnings = is_valid_username(username)
    if not valid:
        return f"{C.RED}[!] Invalid username: {'; '.join(warnings)}{C.RESET}"

    results, parsed, verifications, limitations = [], {}, [], []

    print(f"\n{C.BOLD}{C.CYAN}[*] Starting Social Media OSINT for: {C.GREEN}{username}{C.RESET}")
    print(f"{C.DIM}    Mode: Passive{C.RESET}\n")

    # FIX: Show warnings for problematic usernames (spaces etc)
    for w in warnings:
        print(f"  {C.YELLOW}⚠ {w}{C.RESET}")
        limitations.append(w)

    has_space = ' ' in username
    parsed["Username"] = username
    parsed["Username Length"] = str(len(username))

    if has_space:
        parsed["⚠ Input Type"] = "Likely a real name (contains spaces) — not a standard username"

    # ── 1. SHERLOCK ──────────────────────────────────────────────────
    if check_tool("sherlock"):
        r = run_tool(
            ["sherlock", username, "--print-found", "--no-color", "--timeout", "15"],
            timeout=180, tool_name="sherlock"
        )
        results.append(r)
        if r.success and r.stdout.strip():
            profiles = _parse_sherlock(r.stdout, has_space)
            if profiles:
                parsed["Sherlock Results"] = profiles
                # FIX: Note if results were capped
                raw_count = r.stdout.count("[+]")
                if raw_count > len(profiles):
                    limitations.append(f"Sherlock found {raw_count} results; showing {len(profiles)} (filtered)")
                verifications.append(("✔", f"Sherlock found {len(profiles)} profiles"))
    else:
        results.append(ToolResult("sherlock", False, error_msg="Not installed"))
        limitations.append("sherlock not available — install: pip install sherlock-project")

    # ── 2. MAIGRET ───────────────────────────────────────────────────
    if check_tool("maigret"):
        r = run_tool(
            ["maigret", username, "--no-color", "--timeout", "15"],
            timeout=180, tool_name="maigret"
        )
        results.append(r)
        if r.success and r.stdout.strip():
            profiles = _parse_url_lines(r.stdout)
            if profiles:
                parsed["Maigret Results"] = profiles
    else:
        results.append(ToolResult("maigret", False, error_msg="Not installed"))
        limitations.append("maigret not available — install: pip install maigret")

    # ── 3. HOLEHE (if it looks like an email) ────────────────────────
    if "@" in username and check_tool("holehe"):
        r = run_tool(["holehe", username, "--no-color"], timeout=90, tool_name="holehe")
        results.append(r)
        if r.success:
            found = _parse_holehe(r.stdout)
            if found:
                parsed["Holehe (Email Registrations)"] = found

    # ── 4. GOOGLE DORKS ──────────────────────────────────────────────
    dorks = _generate_username_dorks(username)
    parsed["Google Dork Queries"] = dorks
    results.append(ToolResult("google-dorks", True, stdout="\n".join(dorks)))

    # ── 5. GITHUB API ────────────────────────────────────────────────
    # FIX: Skip GitHub if username has spaces (will 404 anyway)
    if not has_space:
        print_status("GitHub", "api")
        gh = _check_github(username)
        results.append(gh)
        if gh.success:
            try:
                data = json.loads(gh.stdout)
                parsed["GitHub Profile"] = {
                    "Name": str(data.get("name") or "N/A"),
                    "Bio": str(data.get("bio") or "N/A"),
                    "Location": str(data.get("location") or "N/A"),
                    "Public Repos": str(data.get("public_repos", "N/A")),
                    "Followers": str(data.get("followers", "N/A")),
                    "Created": str(data.get("created_at", "N/A")),
                    "URL": str(data.get("html_url", "N/A")),
                }
                verifications.append(("✔", "GitHub profile found"))
                print_status("GitHub", "ok")
            except (json.JSONDecodeError, TypeError):
                print_status("GitHub", "fail")
        else:
            print_status("GitHub", "fail")
    else:
        results.append(ToolResult("github-api", False, error_msg="Skipped — username has spaces"))
        limitations.append("GitHub API skipped (spaces in username)")

    # ── 6. PLATFORM CHECKS ──────────────────────────────────────────
    # FIX: Skip URL-based checks if username has spaces
    if not has_space:
        print(f"  {C.DIM}Checking common platforms...{C.RESET}")
        platform_results = _check_common_platforms(username)
        results.extend(platform_results)
        found_platforms = [r.tool_name.replace("platform-", "") for r in platform_results if r.success]
        not_found = [r.tool_name.replace("platform-", "") for r in platform_results if not r.success]
        if found_platforms:
            parsed["Likely Active Platforms"] = found_platforms
        if not_found:
            parsed["Not Found On"] = not_found
    else:
        limitations.append("Platform URL checks skipped — spaces make URLs invalid")

    # ── CROSS-VERIFICATION ───────────────────────────────────────────
    total_found = len(parsed.get("Sherlock Results", []))
    total_found += len(parsed.get("Maigret Results", []))
    total_found += len(parsed.get("Likely Active Platforms", []))

    if total_found > 0:
        verifications.append(("✔", f"Username found on {total_found}+ platforms total"))
    else:
        verifications.append(("⚠", "Username not found on checked platforms"))

    if not verifications:
        verifications.append(("⚠", "Limited data for cross-verification"))

    # Standard notes
    limitations.extend([
        "Profile existence ≠ ownership — username squatting is common",
        "No private data accessed; all checks use public URLs/APIs",
        "Social accounts NOT fabricated — only verified hits reported",
    ])

    # ── BUILD REPORT ─────────────────────────────────────────────────
    header = format_header("Social Media / Username", username, "Passive")
    summary = format_execution_summary(results)
    raw = format_raw_output(results)
    parsed_fmt = format_parsed_data(parsed)
    verify_fmt = format_verification(verifications)
    limit_fmt = format_limitations(limitations)

    report = build_full_report(header, summary, raw, parsed_fmt, verify_fmt, limit_fmt)

    safe_name = username.replace(' ', '_')
    txt_path = save_report(report, "social", safe_name)
    json_data = {
        "target_type": "social_media", "target": username,
        "parsed_data": parsed,
        "tool_results": [{"tool": r.tool_name, "success": r.success, "error": r.error_msg} for r in results],
        "verifications": [{"icon": i, "msg": m} for i, m in verifications],
        "limitations": limitations,
    }
    json_path = save_json_report(json_data, "social", safe_name)

    print(f"\n  {C.GREEN}[+]{C.RESET} Report saved: {C.BOLD}{txt_path}{C.RESET}")
    print(f"  {C.GREEN}[+]{C.RESET} JSON saved:   {C.BOLD}{json_path}{C.RESET}")
    return report


# ═══════════════════════════════════════════════════════════════════════
# HELPERS
# ═══════════════════════════════════════════════════════════════════════

def _parse_sherlock(output: str, has_space: bool = False) -> list:
    """FIX: Filter out base-domain-only URLs (Discord etc) and %20 false positives."""
    urls = []
    for line in output.split('\n'):
        url_match = re.search(r'(https?://\S+)', line.strip())
        if url_match:
            url = url_match.group(1)
            # Filter: skip bare domain URLs with no path (e.g. https://discord.com)
            path = re.sub(r'^https?://[^/]+/?$', '', url)
            if not path and '/' not in url.split('//', 1)[-1]:
                continue
            # If input had spaces, mark %20 results as unreliable
            if has_space and '%20' in url:
                url = f"{url} [⚠ unreliable — space in username]"
            urls.append(url)
    return urls[:80]


def _parse_url_lines(output: str) -> list:
    urls = []
    for line in output.split('\n'):
        m = re.search(r'(https?://\S+)', line)
        if m:
            urls.append(m.group(1))
    return urls[:50]


def _parse_holehe(output: str) -> list:
    services = []
    for line in output.split('\n'):
        if '[+]' in line or 'exists' in line.lower():
            cleaned = re.sub(r'\[.\]\s*', '', line).strip()
            if cleaned:
                services.append(cleaned)
    return services


def _generate_username_dorks(username: str) -> list:
    return [
        f'"{username}"',
        f'"{username}" site:github.com',
        f'"{username}" site:linkedin.com',
        f'"{username}" site:twitter.com OR site:x.com',
        f'"{username}" site:instagram.com',
        f'"{username}" site:reddit.com',
        f'"{username}" site:medium.com',
        f'"{username}" site:stackoverflow.com',
        f'inurl:"{username}" -site:google.com',
    ]


def _check_github(username: str) -> ToolResult:
    headers = {"Accept": "application/vnd.github.v3+json"}
    key = get_api_key("github") if has_api_key("github") else ""
    if key:
        headers["Authorization"] = f"token {key}"
    encoded = url_encode_username(username)
    resp = api_request(f"https://api.github.com/users/{encoded}", headers=headers)
    if resp["success"]:
        return ToolResult("github-api", True, stdout=json.dumps(resp["data"], indent=2))
    return ToolResult("github-api", False, error_msg=resp.get("error", "Not found"))


def _check_common_platforms(username: str) -> list:
    """FIX: URL-encode username for safe requests."""
    encoded = url_encode_username(username)
    platforms = {
        "Twitter/X": f"https://x.com/{encoded}",
        "Instagram": f"https://www.instagram.com/{encoded}/",
        "Reddit": f"https://www.reddit.com/user/{encoded}",
        "Medium": f"https://medium.com/@{encoded}",
        "Pinterest": f"https://www.pinterest.com/{encoded}/",
        "GitLab": f"https://gitlab.com/{encoded}",
    }
    results = []
    for name, url in platforms.items():
        resp = api_request(url, timeout=10)
        if resp["success"] and resp.get("status") == 200:
            results.append(ToolResult(f"platform-{name}", True, stdout=url))
        else:
            err = resp.get("error", "N/A")
            status = resp.get("status", "")
            results.append(ToolResult(f"platform-{name}", False,
                                      error_msg=f"HTTP {status}" if status else err))
    return results
