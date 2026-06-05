#!/usr/bin/env python3
"""
OSINT Investigation Framework v2.1
For Authorized Law Enforcement Use
"""

import sys
import os
from pathlib import Path

# Ensure the project root is on the import path (needed when running as a script)
_PROJECT_ROOT = str(Path(__file__).resolve().parent)
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from utils.helpers import C, strip_ansi
from config.settings import get_available_tools, load_api_keys, save_api_keys, API_KEYS_FILE
from modules import (domain_osint, ip_osint, email_osint, phone_osint,
                     vehicle_osint, social_osint, file_osint,
                     imei_osint, financial_osint, social_evidence_osint,
                     darkweb_osint)


BANNER = f"""
{C.CYAN}╔══════════════════════════════════════════════════════════════╗
║{C.RESET}{C.BOLD}{C.WHITE}          ██████  ███████ ██ ███    ██ ████████              {C.RESET}{C.CYAN}║
║{C.RESET}{C.BOLD}{C.WHITE}         ██    ██ ██      ██ ████   ██    ██                 {C.RESET}{C.CYAN}║
║{C.RESET}{C.BOLD}{C.GREEN}         ██    ██ ███████ ██ ██ ██  ██    ██                 {C.RESET}{C.CYAN}║
║{C.RESET}{C.BOLD}{C.GREEN}         ██    ██      ██ ██ ██  ██ ██    ██                 {C.RESET}{C.CYAN}║
║{C.RESET}{C.BOLD}{C.GREEN}          ██████  ███████ ██ ██   ████    ██                 {C.RESET}{C.CYAN}║
║{C.RESET}                                                             {C.CYAN}║
║{C.RESET}  {C.BOLD}OSINT Investigation Framework{C.RESET} {C.DIM}created by JHAGAN{C.RESET}                        {C.CYAN}║
║{C.RESET}  {C.DIM}For Authorized Law Enforcement Use{C.RESET}                        {C.CYAN}║
╚══════════════════════════════════════════════════════════════╝{C.RESET}
"""

MENU = f"""
{C.CYAN}┌──────────────────────────────────────────────────────┐{C.RESET}
{C.CYAN}│{C.RESET}  {C.BOLD}{C.WHITE}         INVESTIGATION MODULES{C.RESET}                      {C.CYAN}│{C.RESET}
{C.CYAN}├──────────────────────────────────────────────────────┤{C.RESET}
{C.CYAN}│{C.RESET}  {C.GREEN}[ 1]{C.RESET}  🌐  Domain OSINT                             {C.CYAN}│{C.RESET}
{C.CYAN}│{C.RESET}  {C.GREEN}[ 2]{C.RESET}  🔍  IP Address OSINT                         {C.CYAN}│{C.RESET}
{C.CYAN}│{C.RESET}  {C.GREEN}[ 3]{C.RESET}  📧  Email OSINT                               {C.CYAN}│{C.RESET}
{C.CYAN}│{C.RESET}  {C.GREEN}[ 4]{C.RESET}  📱  Phone Number OSINT                        {C.CYAN}│{C.RESET}
{C.CYAN}│{C.RESET}  {C.GREEN}[ 5]{C.RESET}  🚗  Vehicle / RC / Challan OSINT (India)      {C.CYAN}│{C.RESET}
{C.CYAN}│{C.RESET}  {C.GREEN}[ 6]{C.RESET}  🧑  Social Media / Username OSINT             {C.CYAN}│{C.RESET}
{C.CYAN}│{C.RESET}  {C.GREEN}[ 7]{C.RESET}  📂  File / Metadata OSINT                     {C.CYAN}│{C.RESET}
{C.CYAN}│{C.RESET}                                                      {C.CYAN}│{C.RESET}
{C.CYAN}│{C.RESET}  {C.BOLD}{C.WHITE}         LAW ENFORCEMENT MODULES{C.RESET}                   {C.CYAN}│{C.RESET}
{C.CYAN}├──────────────────────────────────────────────────────┤{C.RESET}
{C.CYAN}│{C.RESET}  {C.GREEN}[ 8]{C.RESET}  📲  IMEI Device Tracking                      {C.CYAN}│{C.RESET}
{C.CYAN}│{C.RESET}  {C.GREEN}[ 9]{C.RESET}  💰  Financial / UPI Investigation              {C.CYAN}│{C.RESET}
{C.CYAN}│{C.RESET}  {C.GREEN}[10]{C.RESET}  📸  Social Media Evidence Archival            {C.CYAN}│{C.RESET}
{C.CYAN}│{C.RESET}  {C.GREEN}[11]{C.RESET}  🕵  Dark Web / Data Breach Lookup             {C.CYAN}│{C.RESET}
{C.CYAN}│{C.RESET}                                                      {C.CYAN}│{C.RESET}
{C.CYAN}│{C.RESET}  {C.YELLOW}[98]{C.RESET}  ⚙   System Status & Tool Check               {C.CYAN}│{C.RESET}
{C.CYAN}│{C.RESET}  {C.YELLOW}[99]{C.RESET}  🔑  Configure API Keys                       {C.CYAN}│{C.RESET}
{C.CYAN}│{C.RESET}  {C.RED}[ 0]{C.RESET}  ✕   Exit                                     {C.CYAN}│{C.RESET}
{C.CYAN}└──────────────────────────────────────────────────────┘{C.RESET}
"""


def clear():
    os.system('clear' if os.name == 'posix' else 'cls')


def pause():
    input(f"\n  {C.DIM}[Press Enter to continue...]{C.RESET}")


def print_disclaimer():
    print(f"""
{C.YELLOW}┌──────────────────────────────────────────────────────────────┐
│  ⚠  LEGAL DISCLAIMER                                        │
├──────────────────────────────────────────────────────────────┤{C.RESET}
{C.YELLOW}│{C.RESET}  This tool is for {C.BOLD}AUTHORIZED LAW ENFORCEMENT{C.RESET} only.          {C.YELLOW}│{C.RESET}
{C.YELLOW}│{C.RESET}  Unauthorized use may violate applicable laws.              {C.YELLOW}│{C.RESET}
{C.YELLOW}│{C.RESET}                                                             {C.YELLOW}│{C.RESET}
{C.YELLOW}│{C.RESET}  {C.GREEN}✔{C.RESET} All methods are PASSIVE unless explicitly activated     {C.YELLOW}│{C.RESET}
{C.YELLOW}│{C.RESET}  {C.GREEN}✔{C.RESET} No data is fabricated or guessed                       {C.YELLOW}│{C.RESET}
{C.YELLOW}│{C.RESET}  {C.GREEN}✔{C.RESET} No illegal access methods are used                     {C.YELLOW}│{C.RESET}
{C.YELLOW}│{C.RESET}  {C.GREEN}✔{C.RESET} Results must be verified through official channels      {C.YELLOW}│{C.RESET}
{C.YELLOW}└──────────────────────────────────────────────────────────────┘{C.RESET}
""")


def handle_domain():
    print(f"\n  {C.BOLD}{C.CYAN}── Domain OSINT ────────────────────────────────{C.RESET}")
    domain = input(f"  {C.BOLD}Enter domain{C.RESET} (e.g., example.com): ").strip()
    if not domain:
        return print(f"  {C.RED}[!] No domain provided{C.RESET}")
    active = input(f"  Enable active scanning? ({C.GREEN}y{C.RESET}/{C.RED}N{C.RESET}): ").strip().lower() == 'y'
    if active:
        if input(f"  {C.YELLOW}⚠ Active scanning sends packets. Confirm?{C.RESET} (y/N): ").strip().lower() != 'y':
            active = False
    report = domain_osint.investigate(domain, active=active)
    print(report)


def handle_ip():
    print(f"\n  {C.BOLD}{C.CYAN}── IP Address OSINT ────────────────────────────{C.RESET}")
    ip = input(f"  {C.BOLD}Enter IP address{C.RESET} (e.g., 8.8.8.8): ").strip()
    if not ip:
        return print(f"  {C.RED}[!] No IP provided{C.RESET}")
    active = input(f"  Enable active scanning? ({C.GREEN}y{C.RESET}/{C.RED}N{C.RESET}): ").strip().lower() == 'y'
    if active:
        if input(f"  {C.YELLOW}⚠ Confirm active scan?{C.RESET} (y/N): ").strip().lower() != 'y':
            active = False
    print(ip_osint.investigate(ip, active=active))


def handle_email():
    print(f"\n  {C.BOLD}{C.CYAN}── Email OSINT ─────────────────────────────────{C.RESET}")
    email = input(f"  {C.BOLD}Enter email{C.RESET}: ").strip()
    if email:
        print(email_osint.investigate(email))


def handle_phone():
    print(f"\n  {C.BOLD}{C.CYAN}── Phone Number OSINT ──────────────────────────{C.RESET}")
    phone = input(f"  {C.BOLD}Enter phone{C.RESET} (e.g., +911234567890): ").strip()
    if phone:
        print(phone_osint.investigate(phone))


def handle_vehicle():
    print(f"\n  {C.BOLD}{C.CYAN}── Vehicle Number OSINT (India) ────────────────{C.RESET}")
    print(f"  {C.DIM}Formats: MH12AB1234 │ 22BH1234AB │ DL01CAB1234{C.RESET}")
    veh = input(f"  {C.BOLD}Enter vehicle number{C.RESET}: ").strip()
    if veh:
        print(vehicle_osint.investigate(veh))


def handle_social():
    print(f"\n  {C.BOLD}{C.CYAN}── Social Media / Username OSINT ───────────────{C.RESET}")
    username = input(f"  {C.BOLD}Enter username{C.RESET}: ").strip()
    if username:
        print(social_osint.investigate(username))


def handle_file():
    print(f"\n  {C.BOLD}{C.CYAN}── File / Metadata OSINT ───────────────────────{C.RESET}")
    filepath = input(f"  {C.BOLD}Enter file path{C.RESET}: ").strip()
    if filepath:
        print(file_osint.investigate(filepath))


def handle_imei():
    print(f"\n  {C.BOLD}{C.CYAN}── IMEI Device Tracking ────────────────────────{C.RESET}")
    print(f"  {C.DIM}Enter 15-digit IMEI (check via *#06# on phone){C.RESET}")
    imei = input(f"  {C.BOLD}Enter IMEI number{C.RESET}: ").strip()
    if not imei:
        return print(f"  {C.RED}[!] No IMEI provided{C.RESET}")
    print(imei_osint.investigate(imei))


def handle_financial():
    print(f"\n  {C.BOLD}{C.CYAN}── Financial / UPI Investigation ───────────────{C.RESET}")
    print(f"  {C.DIM}Supported: UPI ID (user@paytm), IFSC code, bank account, crypto wallet{C.RESET}")
    target = input(f"  {C.BOLD}Enter UPI ID / IFSC / Account / Wallet{C.RESET}: ").strip()
    if not target:
        return print(f"  {C.RED}[!] No input provided{C.RESET}")
    print(financial_osint.investigate(target))


def handle_social_evidence():
    print(f"\n  {C.BOLD}{C.CYAN}── Social Media Evidence Archival ──────────────{C.RESET}")
    print(f"  {C.DIM}Enter profile URL (https://instagram.com/user) or username{C.RESET}")
    target = input(f"  {C.BOLD}Enter URL or username{C.RESET}: ").strip()
    if not target:
        return print(f"  {C.RED}[!] No input provided{C.RESET}")
    print(social_evidence_osint.investigate(target))


def handle_darkweb():
    print(f"\n  {C.BOLD}{C.CYAN}── Dark Web / Data Breach Lookup ───────────────{C.RESET}")
    print(f"  {C.DIM}Supported: Email, phone, username, domain{C.RESET}")
    target = input(f"  {C.BOLD}Enter target (email/phone/username/domain){C.RESET}: ").strip()
    if not target:
        return print(f"  {C.RED}[!] No input provided{C.RESET}")
    print(darkweb_osint.investigate(target))


def handle_status():
    print(f"\n  {C.BOLD}{C.CYAN}── System Status ──────────────────────────────{C.RESET}\n")
    tools = get_available_tools()
    avail = sum(1 for v in tools.values() if v)
    print(f"  {C.BOLD}CLI Tools:{C.RESET} {C.GREEN}{avail}{C.RESET}/{len(tools)}")
    for name, ok in sorted(tools.items()):
        icon = f"{C.GREEN}✔{C.RESET}" if ok else f"{C.RED}✖{C.RESET}"
        print(f"    {icon} {name}")
    print(f"\n  {C.BOLD}API Keys:{C.RESET}")
    keys = load_api_keys()
    for name, val in sorted(keys.items()):
        if val:
            masked = val[:4] + "..." + val[-4:] if len(val) > 8 else "***"
            print(f"    {C.GREEN}✔{C.RESET} {name}: {C.DIM}{masked}{C.RESET}")
        else:
            print(f"    {C.RED}✖{C.RESET} {name}: {C.DIM}not set{C.RESET}")
    print(f"\n  {C.DIM}Config: {API_KEYS_FILE}{C.RESET}")


def handle_api_config():
    print(f"\n  {C.BOLD}{C.CYAN}── API Key Configuration ──────────────────────{C.RESET}")
    keys = load_api_keys()
    api_list = list(keys.keys())
    for i, name in enumerate(api_list, 1):
        s = f"{C.GREEN}configured{C.RESET}" if keys[name] else f"{C.RED}not set{C.RESET}"
        print(f"    [{i}] {name:20s} ({s})")
    print(f"    [0] Save and return")
    while True:
        choice = input(f"\n  Select (0 to save): ").strip()
        if choice == "0":
            save_api_keys(keys)
            print(f"  {C.GREEN}[+] API keys saved!{C.RESET}")
            break
        try:
            idx = int(choice) - 1
            if 0 <= idx < len(api_list):
                name = api_list[idx]
                new_val = input(f"  Enter key for {C.BOLD}{name}{C.RESET} (empty to skip): ").strip()
                if new_val:
                    keys[name] = new_val
                    print(f"  {C.GREEN}[+]{C.RESET} {name} updated")
        except ValueError:
            print(f"  {C.RED}[!] Invalid input{C.RESET}")


def main():
    clear()
    print(BANNER)
    print_disclaimer()
    confirm = input(f"  Do you have legal authorization? ({C.GREEN}y{C.RESET}/{C.RED}N{C.RESET}): ").strip().lower()
    if confirm != 'y':
        print(f"\n  {C.RED}[!] Authorization not confirmed. Exiting.{C.RESET}")
        sys.exit(0)

    handlers = {
        "1": handle_domain, "2": handle_ip, "3": handle_email, "4": handle_phone,
        "5": handle_vehicle, "6": handle_social, "7": handle_file,
        "8": handle_imei, "9": handle_financial,
        "10": handle_social_evidence, "11": handle_darkweb,
        "98": handle_status, "99": handle_api_config,
    }

    while True:
        print(MENU)
        choice = input(f"  {C.BOLD}Select module{C.RESET} [0-11, 98-99]: ").strip()
        if choice == "0":
            print(f"\n  {C.CYAN}[*] Exiting OSINT Framework. Stay safe.{C.RESET}\n")
            break
        handler = handlers.get(choice)
        if handler:
            try:
                handler()
            except KeyboardInterrupt:
                print(f"\n\n  {C.YELLOW}[!] Interrupted{C.RESET}")
            except Exception as e:
                print(f"\n  {C.RED}[!] Error: {e}{C.RESET}")
            pause()
        else:
            print(f"  {C.RED}[!] Invalid selection{C.RESET}")


if __name__ == "__main__":
    main()
