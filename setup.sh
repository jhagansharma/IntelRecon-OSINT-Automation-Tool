#!/bin/bash
# ══════════════════════════════════════════════════════════════════════
# OSINT Framework - Setup & Dependency Installer
# For Kali Linux
# ══════════════════════════════════════════════════════════════════════

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

echo -e "${CYAN}"
echo "╔══════════════════════════════════════════════════════╗"
echo "║     OSINT Framework - Setup & Dependency Installer   ║"
echo "╚══════════════════════════════════════════════════════╝"
echo -e "${NC}"

# ── Check root ──────────────────────────────────────────────────────
if [ "$EUID" -ne 0 ]; then
    echo -e "${YELLOW}[!] Some packages require root. Run with sudo for full install.${NC}"
    echo "    Continuing with user-level setup..."
    SUDO=""
else
    SUDO="sudo"
fi

# ── Update repos ────────────────────────────────────────────────────
echo -e "\n${CYAN}[*] Updating package lists...${NC}"
$SUDO apt-get update -qq 2>/dev/null || true

# ── Core tools (usually pre-installed on Kali) ──────────────────────
echo -e "\n${CYAN}[*] Installing core OSINT tools...${NC}"
CORE_TOOLS=(
    whois dnsutils host ipcalc traceroute mtr-tiny
    nmap nikto sslscan
    exiftool binwalk pdftotext mediainfo
    curl wget jq
)

for tool in "${CORE_TOOLS[@]}"; do
    # Map tool name to package name where they differ
    case $tool in
        dnsutils)   pkg="dnsutils" ;;
        host)       pkg="bind9-host" ;;
        mtr-tiny)   pkg="mtr-tiny" ;;
        exiftool)   pkg="libimage-exiftool-perl" ;;
        pdftotext)  pkg="poppler-utils" ;;
        *)          pkg="$tool" ;;
    esac

    if dpkg -l "$pkg" &>/dev/null 2>&1; then
        echo -e "  ${GREEN}✔${NC} $tool (already installed)"
    else
        echo -e "  ${YELLOW}→${NC} Installing $tool ($pkg)..."
        $SUDO apt-get install -y -qq "$pkg" 2>/dev/null || echo -e "  ${RED}✖${NC} Failed to install $pkg"
    fi
done

# ── DNS Enumeration tools ───────────────────────────────────────────
echo -e "\n${CYAN}[*] Installing DNS enumeration tools...${NC}"
DNS_TOOLS=(dnsenum dnsrecon)
for tool in "${DNS_TOOLS[@]}"; do
    if command -v "$tool" &>/dev/null; then
        echo -e "  ${GREEN}✔${NC} $tool (found)"
    else
        echo -e "  ${YELLOW}→${NC} Installing $tool..."
        $SUDO apt-get install -y -qq "$tool" 2>/dev/null || echo -e "  ${RED}✖${NC} $tool not available in repos"
    fi
done

# ── Amass ───────────────────────────────────────────────────────────
echo -e "\n${CYAN}[*] Checking amass...${NC}"
if command -v amass &>/dev/null; then
    echo -e "  ${GREEN}✔${NC} amass (found)"
else
    echo -e "  ${YELLOW}→${NC} Installing amass..."
    $SUDO apt-get install -y -qq amass 2>/dev/null || {
        echo -e "  ${YELLOW}!${NC} amass not in repos. Install manually:"
        echo "    go install -v github.com/owasp-amass/amass/v4/...@master"
    }
fi

# ── WhatWeb ─────────────────────────────────────────────────────────
echo -e "\n${CYAN}[*] Checking whatweb...${NC}"
if command -v whatweb &>/dev/null; then
    echo -e "  ${GREEN}✔${NC} whatweb (found)"
else
    $SUDO apt-get install -y -qq whatweb 2>/dev/null || echo -e "  ${RED}✖${NC} whatweb not available"
fi

# ── Python pip tools ────────────────────────────────────────────────
echo -e "\n${CYAN}[*] Installing Python-based OSINT tools...${NC}"

# Ensure pip
python3 -m pip --version &>/dev/null || {
    echo -e "  ${YELLOW}→${NC} Installing pip..."
    $SUDO apt-get install -y -qq python3-pip
}

PIP_TOOLS=(
    "sherlock-project"
    "maigret"
    "holehe"
)

for tool in "${PIP_TOOLS[@]}"; do
    echo -e "  ${YELLOW}→${NC} pip install $tool..."
    python3 -m pip install --break-system-packages -q "$tool" 2>/dev/null || {
        python3 -m pip install -q "$tool" 2>/dev/null || echo -e "  ${RED}✖${NC} Failed: $tool"
    }
done

# ── PhoneInfoga (Go binary) ────────────────────────────────────────
echo -e "\n${CYAN}[*] Checking phoneinfoga...${NC}"
if command -v phoneinfoga &>/dev/null; then
    echo -e "  ${GREEN}✔${NC} phoneinfoga (found)"
else
    echo -e "  ${YELLOW}!${NC} phoneinfoga not found. Install manually:"
    echo "    curl -sSL https://raw.githubusercontent.com/sundowndev/phoneinfoga/master/support/scripts/install | bash"
    echo "    sudo mv ./phoneinfoga /usr/local/bin/"
fi

# ── Create directories ──────────────────────────────────────────────
echo -e "\n${CYAN}[*] Setting up framework directories...${NC}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
mkdir -p "$SCRIPT_DIR/reports"
mkdir -p "$SCRIPT_DIR/config"

# ── Create default API keys file if not exists ──────────────────────
if [ ! -f "$SCRIPT_DIR/config/api_keys.json" ]; then
    echo -e "  ${YELLOW}→${NC} Creating default API keys config..."
    cat > "$SCRIPT_DIR/config/api_keys.json" << 'EOF'
{
  "virustotal": "",
  "shodan": "",
  "securitytrails": "",
  "ipinfo": "",
  "abuseipdb": "",
  "haveibeenpwned": "",
  "hunter_io": "",
  "numverify": "",
  "twilio_sid": "",
  "twilio_token": "",
  "github": ""
}
EOF
    echo -e "  ${GREEN}✔${NC} Config created at config/api_keys.json"
else
    echo -e "  ${GREEN}✔${NC} API keys config exists"
fi

# ── Final verification ──────────────────────────────────────────────
echo -e "\n${CYAN}[*] Running tool verification...${NC}"
echo ""
TOOLS_CHECK=(
    whois dig nslookup host dnsenum dnsrecon amass
    whatweb sslscan nmap nikto
    geoiplookup ipcalc traceroute mtr
    sherlock maigret holehe phoneinfoga
    exiftool strings binwalk pdfinfo mediainfo
    curl python3
)

AVAILABLE=0
TOTAL=${#TOOLS_CHECK[@]}

for tool in "${TOOLS_CHECK[@]}"; do
    if command -v "$tool" &>/dev/null; then
        echo -e "  ${GREEN}✔${NC} $tool"
        ((AVAILABLE++))
    else
        echo -e "  ${RED}✖${NC} $tool"
    fi
done

echo ""
echo -e "${CYAN}══════════════════════════════════════════════════════${NC}"
echo -e "  Tools available: ${GREEN}${AVAILABLE}${NC}/${TOTAL}"
echo -e "  Reports dir:     $SCRIPT_DIR/reports/"
echo -e "  API config:      $SCRIPT_DIR/config/api_keys.json"
echo -e ""
echo -e "  ${GREEN}Setup complete!${NC} Run with:"
echo -e "    ${CYAN}python3 $SCRIPT_DIR/osint.py${NC}"
echo -e "${CYAN}══════════════════════════════════════════════════════${NC}"
