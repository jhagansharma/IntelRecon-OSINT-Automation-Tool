"""
File & Metadata OSINT Module.
"""

import os
import re
import json
from config.settings import check_tool, TOOL_TIMEOUT
from utils.helpers import (
    run_tool, ToolResult, C,
    format_header, format_execution_summary, format_raw_output,
    format_parsed_data, format_verification, format_limitations,
    build_full_report, save_report, save_json_report
)


def investigate(filepath: str) -> str:
    filepath = filepath.strip()
    if not os.path.isfile(filepath):
        return f"{C.RED}[!] File not found: {filepath}{C.RESET}"

    filename = os.path.basename(filepath)
    filesize = os.path.getsize(filepath)
    ext = os.path.splitext(filename)[1].lower()

    results, parsed, verifications, limitations = [], {}, [], []

    print(f"\n{C.BOLD}{C.CYAN}[*] Starting File/Metadata OSINT for: {C.GREEN}{filename}{C.RESET}")
    print(f"{C.DIM}    Size: {filesize:,} bytes{C.RESET}\n")

    parsed["Filename"] = filename
    parsed["File Size"] = f"{filesize:,} bytes"
    parsed["Extension"] = ext or "(none)"

    # exiftool
    if check_tool("exiftool"):
        r = run_tool(["exiftool", filepath], tool_name="exiftool")
        results.append(r)
        if r.success:
            parsed["Exif Metadata"] = _parse_exiftool(r.stdout)
        r_json = run_tool(["exiftool", "-json", filepath], tool_name="exiftool-json")
        results.append(r_json)
    else:
        results.append(ToolResult("exiftool", False, error_msg="Not installed"))
        limitations.append("exiftool not available — primary metadata extraction skipped")

    # strings
    if check_tool("strings"):
        r = run_tool(["strings", "-n", "8", filepath], tool_name="strings")
        results.append(r)
        if r.success and r.stdout.strip():
            lines = r.stdout.strip().split('\n')
            interesting = _find_interesting_strings(lines)
            if interesting:
                parsed["Interesting Strings"] = interesting
            parsed["Total Readable Strings"] = str(len(lines))
    else:
        results.append(ToolResult("strings", False, error_msg="Not installed"))

    # binwalk
    if check_tool("binwalk"):
        r = run_tool(["binwalk", "--signature", filepath], tool_name="binwalk")
        results.append(r)
        if r.success and r.stdout.strip():
            parsed["Embedded Signatures (binwalk)"] = r.stdout.strip()
    else:
        results.append(ToolResult("binwalk", False, error_msg="Not installed"))

    # pdfinfo
    if ext == ".pdf" and check_tool("pdfinfo"):
        r = run_tool(["pdfinfo", filepath], tool_name="pdfinfo")
        results.append(r)
        if r.success:
            parsed["PDF Info"] = {k.strip(): v.strip() for line in r.stdout.split('\n')
                                  if ':' in line for k, v in [line.split(':', 1)] if v.strip()}

    # mediainfo
    media_exts = {".mp4",".mp3",".avi",".mkv",".mov",".wav",".flac",".webm",".ogg"}
    if ext in media_exts and check_tool("mediainfo"):
        r = run_tool(["mediainfo", filepath], tool_name="mediainfo")
        results.append(r)
        if r.success:
            parsed["Media Info"] = r.stdout.strip()

    # Verification
    exif = parsed.get("Exif Metadata", {})
    if isinstance(exif, dict):
        if exif.get("GPS Latitude") or exif.get("GPS Longitude"):
            verifications.append(("⚠", "GPS coordinates found — location may be embedded"))
        if exif.get("Camera Make") or exif.get("Camera Model"):
            verifications.append(("✔", "Camera/device information found"))
        if exif.get("Software"):
            verifications.append(("✔", f"Creation software: {exif['Software']}"))
        if exif.get("Author") or exif.get("Creator"):
            verifications.append(("⚠", "Author/Creator found in metadata"))

    if not verifications:
        verifications.append(("⚠", "No significant metadata findings"))

    limitations.append("Metadata can be spoofed or stripped — treat as indicators, not proof")

    header = format_header("File/Metadata", filename, "Passive")
    summary = format_execution_summary(results)
    raw = format_raw_output(results)
    parsed_fmt = format_parsed_data(parsed)
    verify_fmt = format_verification(verifications)
    limit_fmt = format_limitations(limitations)
    report = build_full_report(header, summary, raw, parsed_fmt, verify_fmt, limit_fmt)

    txt_path = save_report(report, "file", filename)
    json_path = save_json_report({
        "target_type": "file_metadata", "target": filename, "parsed_data": parsed,
        "tool_results": [{"tool": r.tool_name, "success": r.success, "error": r.error_msg} for r in results],
        "verifications": [{"icon": i, "msg": m} for i, m in verifications],
        "limitations": limitations,
    }, "file", filename)

    print(f"\n  {C.GREEN}[+]{C.RESET} Report saved: {C.BOLD}{txt_path}{C.RESET}")
    print(f"  {C.GREEN}[+]{C.RESET} JSON saved:   {C.BOLD}{json_path}{C.RESET}")
    return report


def _parse_exiftool(output):
    interesting = {"File Type","MIME Type","Image Size","Create Date","Modify Date",
                   "Camera Make","Camera Model","Software","GPS Latitude","GPS Longitude",
                   "GPS Position","Author","Creator","Producer","Title","Subject",
                   "Copyright","Artist","Comment","Description"}
    data = {}
    for line in output.split('\n'):
        if ':' in line:
            k, v = line.split(':', 1)
            k, v = k.strip(), v.strip()
            if k in interesting and v:
                data[k] = v
    return data

def _find_interesting_strings(lines):
    patterns = [(r'https?://\S+', "URL"), (r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', "Email"),
                (r'\b(?:\d{1,3}\.){3}\d{1,3}\b', "IP"), (r'(?:password|secret|token|api.?key)\s*[:=]', "Credential-like"),
                (r'(?:C:\\|/home/|/Users/)\S+', "File path")]
    found, seen = [], set()
    for line in lines[:5000]:
        for pat, cat in patterns:
            for m in re.findall(pat, line, re.IGNORECASE):
                key = f"{cat}: {m}"
                if key not in seen:
                    seen.add(key)
                    found.append(key)
                    if len(found) >= 50:
                        return found
    return found
