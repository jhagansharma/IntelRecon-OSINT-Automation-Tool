"""
Shared VPN / Proxy / CDN / Hosting provider signatures.
Used by both domain_osint and ip_osint modules.
"""

VPN_PROXY_SIGNATURES = {
    # VPN Providers
    "nordvpn": "NordVPN",
    "expressvpn": "ExpressVPN",
    "surfshark": "Surfshark",
    "cyberghost": "CyberGhost VPN",
    "privateinternetaccess": "PIA VPN",
    "protonvpn": "ProtonVPN",
    "mullvad": "Mullvad VPN",
    "ipvanish": "IPVanish",
    "hidemyass": "HideMyAss VPN",
    "tunnelbear": "TunnelBear",
    "windscribe": "Windscribe",
    "vyprvpn": "VyprVPN",
    "purevpn": "PureVPN",
    "hotspot shield": "Hotspot Shield",
    "strong vpn": "StrongVPN",
    "torguard": "TorGuard",
    # Proxy / anonymizer
    "m247": "M247 (VPN/Proxy Infrastructure)",
    "datacamp": "Datacamp (VPN/Proxy)",
    "choopa": "Choopa/Vultr (VPN Hosting)",
    "frantech": "FranTech/BuyVM (VPN Hosting)",
    # CDN / Cloud
    "cloudflare": "Cloudflare CDN (real IP hidden)",
    "akamai": "Akamai CDN",
    "fastly": "Fastly CDN",
    "incapsula": "Imperva/Incapsula (WAF/CDN)",
    "sucuri": "Sucuri (WAF/CDN)",
    "stackpath": "StackPath CDN",
    "amazon": "AWS (Cloud)",
    "microsoft": "Azure (Cloud)",
    "google cloud": "Google Cloud",
    "digitalocean": "DigitalOcean (Cloud)",
    "linode": "Linode/Akamai (Cloud)",
    "ovh": "OVH (Hosting)",
    "hetzner": "Hetzner (Hosting)",
    "contabo": "Contabo (Hosting)",
}
