"""
Social Media Evidence Archival Module — Profile detection, content archival,
fake account detection, and evidence preservation for court cases.
For authorized law enforcement use only.
"""

import re
import json
import hashlib
from datetime import datetime
from config.settings import check_tool, has_api_key, get_api_key, TOOL_TIMEOUT, REPORTS_DIR
from utils.helpers import (
    run_tool, api_request, ToolResult, C,
    print_status, url_encode_username, is_valid_username,
    format_header, format_execution_summary, format_raw_output,
    format_parsed_data, format_verification, format_limitations,
    build_full_report, save_report, save_json_report, sanitize_input,
    strip_ansi
)


def investigate(target: str) -> str:
    """
    Investigate a social media profile URL or username with evidence archival.
    Input can be a URL (https://instagram.com/user) or username.
    """
    target = sanitize_input(target).strip()
    if not target:
        return f"{C.RED}[!] No input provided{C.RESET}"

    results, parsed, verifications, limitations = [], {}, [], []

    # Detect if input is URL or username
    is_url = target.startswith(("http://", "https://"))
    if is_url:
        platform, username = _extract_from_url(target)
        parsed["Input URL"] = target
        parsed["Detected Platform"] = platform or "Unknown"
        parsed["Extracted Username"] = username or "N/A"
    else:
        platform = None
        username = target
        valid, username, warnings = is_valid_username(username)
        if not valid:
            return f"{C.RED}[!] Invalid username: {'; '.join(warnings)}{C.RESET}"
        for w in warnings:
            limitations.append(w)

    parsed["Target"] = target
    parsed["Investigation Timestamp"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print(f"\n{C.BOLD}{C.CYAN}[*] Starting Social Media Evidence Collection for: {C.GREEN}{target}{C.RESET}")
    print(f"{C.DIM}    Mode: Passive (Evidence Preservation){C.RESET}\n")

    # ─── 1. WAYBACK MACHINE ARCHIVAL ─────────────────────────────
    if is_url:
        print_status("Wayback Machine", "api")
        wb_result = _check_wayback(target)
        results.append(wb_result)
        if wb_result.success:
            try:
                wb_data = json.loads(wb_result.stdout)
                parsed["Wayback Machine"] = wb_data
                verifications.append(("✔", "Wayback Machine snapshots found"))
            except (json.JSONDecodeError, TypeError):
                pass
            print_status("Wayback Machine", "ok")
        else:
            print_status("Wayback Machine", "fail")
            limitations.append("Wayback Machine archive not available for this URL")

        # Request new archive snapshot
        print_status("Archive Request", "api")
        archive_result = _request_archive(target)
        results.append(archive_result)
        if archive_result.success:
            parsed["Archive Snapshot Requested"] = "Yes — saved to Wayback Machine"
            verifications.append(("✔", "New Wayback Machine snapshot requested"))
            print_status("Archive Request", "ok")
        else:
            print_status("Archive Request", "fail")

    # ─── 2. PROFILE AVAILABILITY CHECK ───────────────────────────
    if username and not (' ' in username):
        print_status("Profile Check", "running")
        profile_results = _check_profiles_detailed(username)
        active_profiles = []
        inactive_profiles = []
        for pr in profile_results:
            results.append(pr)
            if pr.success:
                active_profiles.append(pr.tool_name.replace("profile-", ""))
            else:
                inactive_profiles.append(pr.tool_name.replace("profile-", ""))

        if active_profiles:
            parsed["Active Profiles Found"] = active_profiles
            verifications.append(("✔", f"Profile active on {len(active_profiles)} platforms"))
        if inactive_profiles:
            parsed["Not Found On"] = inactive_profiles
        print_status("Profile Check", "ok")

    # ─── 3. ACCOUNT AGE / CREATION ESTIMATION ───────────────────
    if username and not (' ' in username):
        print_status("Account Age Analysis", "running")
        age_data = _estimate_account_age(username)
        if age_data:
            parsed["Account Age Analysis"] = age_data
            results.append(ToolResult("account-age", True,
                                      stdout=json.dumps(age_data, indent=2)))
        else:
            results.append(ToolResult("account-age", False,
                                      error_msg="Could not estimate account age"))
        print_status("Account Age Analysis", "ok")

    # ─── 4. FAKE ACCOUNT INDICATORS ─────────────────────────────
    print_status("Fake Account Analysis", "running")
    fake_indicators = _analyze_fake_indicators(username, parsed)
    parsed["Fake Account Indicators"] = fake_indicators
    results.append(ToolResult("fake-analysis", True,
                              stdout=json.dumps(fake_indicators, indent=2)))
    print_status("Fake Account Analysis", "ok")

    # ─── 5. GITHUB DETAILED (if applicable) ──────────────────────
    if username and not (' ' in username):
        print_status("GitHub Deep", "api")
        gh_result = _github_deep_check(username)
        results.append(gh_result)
        if gh_result.success:
            try:
                gh_data = json.loads(gh_result.stdout)
                parsed["GitHub Detailed"] = gh_data
                print_status("GitHub Deep", "ok")
            except (json.JSONDecodeError, TypeError):
                print_status("GitHub Deep", "fail")
        else:
            print_status("GitHub Deep", "fail")

    # ─── 6. EVIDENCE HASH ────────────────────────────────────────
    print_status("Evidence Hash", "running")
    evidence_text = json.dumps(parsed, indent=2, default=str)
    evidence_hash = hashlib.sha256(evidence_text.encode()).hexdigest()
    parsed["Evidence Integrity"] = {
        "SHA-256 Hash": evidence_hash,
        "Timestamp": datetime.now().isoformat(),
        "Purpose": "Chain-of-custody integrity check — hash covers all collected data",
    }
    results.append(ToolResult("evidence-hash", True,
                              stdout=f"SHA-256: {evidence_hash}"))
    verifications.append(("✔", f"Evidence hashed: {evidence_hash[:32]}..."))
    print_status("Evidence Hash", "ok")

    # ─── 7. SEARCH QUERIES ───────────────────────────────────────
    dorks = _generate_evidence_dorks(target, username, platform)
    parsed["Investigation Queries"] = dorks
    results.append(ToolResult("search-queries", True, stdout="\n".join(dorks)))

    # ─── 8. EVIDENCE PRESERVATION GUIDE ──────────────────────────
    parsed["Evidence Preservation Steps"] = [
        "1. Screenshot profile page with visible URL bar and timestamp",
        "2. Screenshot all relevant posts/messages with timestamps",
        "3. Save page source (Ctrl+U) for each evidence page",
        "4. Use Wayback Machine save link to archive the page",
        "5. Record video of scrolling through profile (screen recording)",
        "6. Calculate SHA-256 hash of all screenshots",
        "7. Document investigator name, case number, and collection time",
        "8. Maintain chain-of-custody log for all digital evidence",
    ]

    # ─── VERIFICATION ────────────────────────────────────────────
    if not verifications:
        verifications.append(("⚠", "Limited data for verification"))

    # ─── LIMITATIONS ─────────────────────────────────────────────
    limitations.extend([
        "⚠ LEGAL: Social media evidence collection must follow IT Act and platform ToS",
        "Private accounts/DMs not accessible — requires platform cooperation via court order",
        "Profile screenshots should be taken with visible URL and timestamp for court",
        "Social media platforms may not preserve deleted content — archive immediately",
        "Fake account detection is heuristic-based — not definitive",
        "Platform cooperation for IP logs/login history requires proper legal process",
    ])

    # ─── BUILD REPORT ────────────────────────────────────────────
    header = format_header("Social Media Evidence", target, "Passive (Evidence Collection)")
    summary = format_execution_summary(results)
    raw = format_raw_output(results)
    parsed_fmt = format_parsed_data(parsed)
    verify_fmt = format_verification(verifications)
    limit_fmt = format_limitations(limitations)
    report = build_full_report(header, summary, raw, parsed_fmt, verify_fmt, limit_fmt)

    safe_target = re.sub(r'[^\w\-.]', '_', target)[:80]
    txt_path = save_report(report, "social_evidence", safe_target)
    json_path = save_json_report({
        "target_type": "social_media_evidence", "target": target,
        "parsed_data": parsed, "evidence_hash": evidence_hash,
        "tool_results": [{"tool": r.tool_name, "success": r.success, "error": r.error_msg} for r in results],
        "verifications": [{"icon": i, "msg": m} for i, m in verifications],
        "limitations": limitations,
    }, "social_evidence", safe_target)

    print(f"\n  {C.GREEN}[+]{C.RESET} Report saved: {C.BOLD}{txt_path}{C.RESET}")
    print(f"  {C.GREEN}[+]{C.RESET} JSON saved:   {C.BOLD}{json_path}{C.RESET}")
    print(f"  {C.GREEN}[+]{C.RESET} Evidence SHA-256: {C.BOLD}{evidence_hash}{C.RESET}")
    return report


# ═══════════════════════════════════════════════════════════════════════════════
# HELPERS
# ═══════════════════════════════════════════════════════════════════════════════

def _extract_from_url(url: str) -> tuple:
    """Extract platform and username from social media URL."""
    patterns = {
        "Instagram": r'instagram\.com/([^/?#]+)',
        "Twitter/X": r'(?:twitter|x)\.com/([^/?#]+)',
        "Facebook": r'facebook\.com/([^/?#]+)',
        "LinkedIn": r'linkedin\.com/in/([^/?#]+)',
        "YouTube": r'youtube\.com/(?:@|channel/|user/)([^/?#]+)',
        "TikTok": r'tiktok\.com/@([^/?#]+)',
        "Reddit": r'reddit\.com/(?:u|user)/([^/?#]+)',
        "GitHub": r'github\.com/([^/?#]+)',
        "Telegram": r't\.me/([^/?#]+)',
        "Pinterest": r'pinterest\.com/([^/?#]+)',
        "Snapchat": r'snapchat\.com/add/([^/?#]+)',
        "Threads": r'threads\.net/@?([^/?#]+)',
    }
    for platform, pattern in patterns.items():
        m = re.search(pattern, url, re.IGNORECASE)
        if m:
            username = m.group(1).strip('/')
            return platform, username
    return None, None


def _check_wayback(url: str) -> ToolResult:
    """Check Wayback Machine for archived snapshots."""
    api_url = f"https://archive.org/wayback/available?url={url}"
    resp = api_request(api_url, timeout=15)
    if resp["success"] and isinstance(resp.get("data"), dict):
        snapshots = resp["data"].get("archived_snapshots", {})
        closest = snapshots.get("closest", {})
        if closest:
            info = {
                "Latest Snapshot": closest.get("url", "N/A"),
                "Timestamp": closest.get("timestamp", "N/A"),
                "Available": "Yes",
                "Status": closest.get("status", "N/A"),
            }
            return ToolResult("wayback-check", True, stdout=json.dumps(info))
    return ToolResult("wayback-check", False, error_msg="No Wayback snapshots found")


def _request_archive(url: str) -> ToolResult:
    """Request Wayback Machine to save a new snapshot."""
    save_url = f"https://web.archive.org/save/{url}"
    resp = api_request(save_url, timeout=30)
    if resp["success"]:
        return ToolResult("wayback-save", True,
                          stdout=f"Archive requested: {save_url}")
    return ToolResult("wayback-save", False,
                      error_msg="Could not request archive snapshot")


def _check_profiles_detailed(username: str) -> list:
    """Check multiple platforms for profile existence."""
    encoded = url_encode_username(username)
    platforms = {
        "Instagram": f"https://www.instagram.com/{encoded}/",
        "Twitter/X": f"https://x.com/{encoded}",
        "Facebook": f"https://www.facebook.com/{encoded}",
        "GitHub": f"https://github.com/{encoded}",
        "Reddit": f"https://www.reddit.com/user/{encoded}",
        "LinkedIn": f"https://www.linkedin.com/in/{encoded}",
        "Medium": f"https://medium.com/@{encoded}",
        "YouTube": f"https://www.youtube.com/@{encoded}",
        "TikTok": f"https://www.tiktok.com/@{encoded}",
        "Pinterest": f"https://www.pinterest.com/{encoded}/",
        "Threads": f"https://www.threads.net/@{encoded}",
        "GitLab": f"https://gitlab.com/{encoded}",
    }
    results = []
    for name, url in platforms.items():
        resp = api_request(url, timeout=8)
        if resp["success"] and resp.get("status") == 200:
            results.append(ToolResult(f"profile-{name}", True, stdout=url))
        else:
            status = resp.get("status", "")
            results.append(ToolResult(f"profile-{name}", False,
                                      error_msg=f"HTTP {status}" if status else "Not found"))
    return results


def _estimate_account_age(username: str) -> dict:
    """Estimate account age using GitHub API (reliable creation date)."""
    encoded = url_encode_username(username)
    headers = {"Accept": "application/vnd.github.v3+json"}
    key = get_api_key("github") if has_api_key("github") else ""
    if key:
        headers["Authorization"] = f"token {key}"

    resp = api_request(f"https://api.github.com/users/{encoded}", headers=headers, timeout=10)
    if resp["success"] and isinstance(resp.get("data"), dict):
        data = resp["data"]
        created = data.get("created_at", "")
        if created:
            return {
                "GitHub Created": created,
                "GitHub Updated": data.get("updated_at", "N/A"),
                "Note": "GitHub creation date can indicate minimum account age for this username",
            }
    return {}


def _analyze_fake_indicators(username: str, parsed: dict) -> dict:
    """Analyze indicators that might suggest a fake/bot account."""
    indicators = {}
    risk_score = 0

    # Username pattern analysis
    if username:
        # Random-looking username
        if re.match(r'^[a-z]{2,4}\d{6,}$', username.lower()):
            indicators["Name Pattern"] = "⚠ Random-looking (short letters + many numbers)"
            risk_score += 2
        elif re.match(r'^[a-z]+\d{4,}$', username.lower()):
            indicators["Name Pattern"] = "⚠ Generated-looking (word + numbers)"
            risk_score += 1
        elif re.match(r'^[a-z]+[._][a-z]+$', username.lower()):
            indicators["Name Pattern"] = "✔ Natural (name.name pattern)"
        else:
            indicators["Name Pattern"] = "Neutral"

        # Too many underscores/dots
        special_count = username.count('_') + username.count('.')
        if special_count >= 3:
            indicators["Special Characters"] = f"⚠ High ({special_count}) — common in fake accounts"
            risk_score += 1

        # Length analysis
        if len(username) > 25:
            indicators["Length"] = f"⚠ Very long ({len(username)} chars)"
            risk_score += 1
        elif len(username) < 4:
            indicators["Length"] = f"⚠ Very short ({len(username)} chars)"
            risk_score += 1

    # Platform presence
    active = parsed.get("Active Profiles Found", [])
    if len(active) == 0:
        indicators["Platform Presence"] = "⚠ Not found on any major platform"
        risk_score += 2
    elif len(active) == 1:
        indicators["Platform Presence"] = "⚠ Found on only 1 platform — limited presence"
        risk_score += 1
    elif len(active) >= 5:
        indicators["Platform Presence"] = f"✔ Found on {len(active)} platforms — established presence"
    else:
        indicators["Platform Presence"] = f"Moderate — found on {len(active)} platforms"

    # Risk assessment
    if risk_score >= 4:
        indicators["Risk Assessment"] = "🔴 HIGH — multiple fake account indicators"
    elif risk_score >= 2:
        indicators["Risk Assessment"] = "🟡 MEDIUM — some suspicious patterns"
    else:
        indicators["Risk Assessment"] = "🟢 LOW — appears legitimate"

    indicators["Note"] = "This is heuristic analysis only — NOT conclusive proof of fake/real account"

    return indicators


def _github_deep_check(username: str) -> ToolResult:
    """Deep GitHub investigation — repos, activity, email."""
    encoded = url_encode_username(username)
    headers = {"Accept": "application/vnd.github.v3+json"}
    key = get_api_key("github") if has_api_key("github") else ""
    if key:
        headers["Authorization"] = f"token {key}"

    # Get user profile
    resp = api_request(f"https://api.github.com/users/{encoded}", headers=headers, timeout=10)
    if not resp["success"]:
        return ToolResult("github-deep", False, error_msg="GitHub profile not found")

    data = resp["data"]
    info = {
        "Name": str(data.get("name") or "N/A"),
        "Bio": str(data.get("bio") or "N/A"),
        "Location": str(data.get("location") or "N/A"),
        "Company": str(data.get("company") or "N/A"),
        "Email": str(data.get("email") or "N/A (private)"),
        "Blog/Website": str(data.get("blog") or "N/A"),
        "Public Repos": str(data.get("public_repos", 0)),
        "Followers": str(data.get("followers", 0)),
        "Following": str(data.get("following", 0)),
        "Created": str(data.get("created_at", "N/A")),
        "Last Updated": str(data.get("updated_at", "N/A")),
        "Twitter": str(data.get("twitter_username") or "N/A"),
    }

    # Get recent events (activity)
    events_resp = api_request(
        f"https://api.github.com/users/{encoded}/events/public?per_page=5",
        headers=headers, timeout=10
    )
    if events_resp["success"] and isinstance(events_resp.get("data"), list):
        recent_activity = []
        for event in events_resp["data"][:5]:
            recent_activity.append(
                f"{event.get('type', 'Unknown')} on {event.get('repo', {}).get('name', 'N/A')} "
                f"at {event.get('created_at', 'N/A')}"
            )
        if recent_activity:
            info["Recent Activity"] = "; ".join(recent_activity)

    return ToolResult("github-deep", True, stdout=json.dumps(info, indent=2))


def _generate_evidence_dorks(target: str, username: str, platform: str = None) -> list:
    """Generate search queries for evidence collection."""
    dorks = [
        f'"{target}"',
        f'"{username}" site:instagram.com',
        f'"{username}" site:twitter.com OR site:x.com',
        f'"{username}" site:facebook.com',
        f'"{username}" site:t.me OR site:telegram.me',
        f'"{username}" screenshot OR evidence',
        f'"{target}" cached',
    ]
    if platform:
        dorks.append(f'"{username}" "{platform}" profile')
    dorks.extend([
        f'cache:"{target}"',
        f'"{username}" fraud OR scam OR complaint OR FIR',
    ])
    return dorks
