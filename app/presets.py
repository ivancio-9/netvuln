"""Productos CPE habituales en equipos de red, para rellenar el formulario más rápido.

(fabricante:producto tal como aparecen en el NVD). Para cualquier otro equipo usa el buscador CPE.
"""
PRESETS = [
    # etiqueta, vendor, product, palabras clave (fabricante, modelo) para adivinar al importar
    ("Fortinet FortiGate (FortiOS)", "fortinet", "fortios", ("fortinet", "fortigate|fg-|fgt|fwf")),
    ("Fortinet FortiSwitch", "fortinet", "fortiswitch", ("fortinet", "fortiswitch")),
    ("Fortinet FortiAP", "fortinet", "fortiap", ("fortinet", "fortiap")),
    ("Palo Alto (PAN-OS)", "paloaltonetworks", "pan-os", ("palo alto", "")),
    ("Cisco IOS", "cisco", "ios", ("cisco", "isr|ios ")),
    ("Cisco IOS XE (Catalyst 9000, ISR 4000…)", "cisco", "ios_xe", ("cisco", "catalyst 9|c9")),
    ("Cisco NX-OS (Nexus)", "cisco", "nx-os", ("cisco", "nexus")),
    ("Cisco ASA", "cisco", "adaptive_security_appliance_software", ("cisco", "asa")),
    ("Cisco Firepower (FTD)", "cisco", "firepower_threat_defense", ("cisco", "firepower")),
    ("Juniper (Junos OS)", "juniper", "junos", ("juniper", "")),
    ("MikroTik (RouterOS)", "mikrotik", "routeros", ("mikrotik", "")),
    ("SonicWall (SonicOS)", "sonicwall", "sonicos", ("sonicwall", "")),
    ("Sophos Firewall (SFOS)", "sophos", "sfos", ("sophos", "xgs")),
    ("WatchGuard (Fireware)", "watchguard", "fireware", ("watchguard", "")),
    ("Aruba (ArubaOS)", "arubanetworks", "arubaos", ("aruba", "controller")),
    ("Aruba Instant (APs)", "arubanetworks", "instant", ("aruba", "iap")),
    ("pfSense", "netgate", "pfsense", ("netgate", "")),
    ("OPNsense", "opnsense", "opnsense", ("opnsense", "")),
    ("OpenWrt", "openwrt", "openwrt", ("openwrt", "")),
    ("Synology DSM", "synology", "diskstation_manager", ("synology", "")),
]

DEVICE_TYPES = [
    ("switch", "Switch"),
    ("ap", "Punto de acceso"),
    ("router", "Router"),
    ("firewall", "Firewall"),
    ("camara", "Cámara"),
    ("nvr", "Grabador (NVR/DVR)"),
    ("servidor", "Servidor / NAS"),
    ("otro", "Otro"),
]
TYPE_LABELS = dict(DEVICE_TYPES)


def guess(vendor, model):
    v, m = (vendor or "").lower(), (model or "").lower()
    for _label, cv, cp, (kv, km) in PRESETS:
        if kv and kv in v and (not km or any(k.strip() in m for k in km.split("|"))):
            return cv, cp
    return None
