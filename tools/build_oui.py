"""Build app/data/oui.json from the public IEEE MA-L registry (oui.csv).

Download the registry from https://standards-oui.ieee.org/oui/oui.csv, then:
    python tools/build_oui.py path/to/oui.csv

Each entry: {"AA:BB:CC": {"vendor": "<short name>", "hint": "<device type>"}}.
`hint` comes from the vendor keyword table below; unknown vendors get "generic".
"""
from __future__ import annotations

import csv
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "app", "data", "oui.json")

# (regex on the IEEE organization name, short display name, device hint)
VENDORS: list[tuple[str, str, str]] = [
    (r"\bapple\b", "Apple", "mac"),
    (r"raspberry pi", "Raspberry Pi", "linux-server"),
    (r"espressif", "Espressif", "iot"),
    (r"tuya", "Tuya", "iot"),
    (r"shelly|allterco", "Shelly", "iot"),
    (r"philips lighting|signify", "Philips Hue", "iot"),
    (r"sonos", "Sonos", "smart-tv"),
    (r"roku", "Roku", "smart-tv"),
    (r"\blg electronics", "LG", "smart-tv"),
    (r"\bsony\b", "Sony", "smart-tv"),
    (r"nintendo", "Nintendo", "game-console"),
    (r"samsung", "Samsung", "smartphone"),
    (r"xiaomi|beijing xiaomi", "Xiaomi", "smartphone"),
    (r"oneplus", "OnePlus", "smartphone"),
    (r"oppo|realme|vivo mobile", "Oppo/Vivo", "smartphone"),
    (r"motorola mobility", "Motorola", "smartphone"),
    (r"google", "Google", "smartphone"),
    (r"amazon", "Amazon", "iot"),
    (r"huawei", "Huawei", "router"),
    (r"\bzte\b", "ZTE", "router"),
    (r"tp-link|tp link", "TP-Link", "router"),
    (r"netgear", "Netgear", "router"),
    (r"asustek", "ASUS", "router"),
    (r"d-link", "D-Link", "router"),
    (r"linksys|belkin", "Linksys/Belkin", "router"),
    (r"ubiquiti", "Ubiquiti", "router"),
    (r"mikrotik|routerboard", "MikroTik", "router"),
    (r"\bavm\b", "AVM (FRITZ!Box)", "router"),
    (r"technicolor", "Technicolor", "router"),
    (r"sagemcom", "Sagemcom", "router"),
    (r"arcadyan", "Arcadyan", "router"),
    (r"zyxel", "Zyxel", "router"),
    (r"draytek", "DrayTek", "router"),
    (r"tenda", "Tenda", "router"),
    (r"fortinet", "Fortinet", "firewall"),
    (r"palo alto", "Palo Alto Networks", "firewall"),
    (r"sonicwall", "SonicWall", "firewall"),
    (r"cisco", "Cisco", "switch"),
    (r"juniper", "Juniper", "switch"),
    (r"aruba|hewlett packard enterprise", "HPE/Aruba", "switch"),
    (r"hp inc|hewlett[- ]packard", "HP", "printer"),
    (r"canon", "Canon", "printer"),
    (r"seiko epson|\bepson\b", "Epson", "printer"),
    (r"brother industries", "Brother", "printer"),
    (r"lexmark", "Lexmark", "printer"),
    (r"xerox", "Xerox", "printer"),
    (r"kyocera", "Kyocera", "printer"),
    (r"ricoh", "Ricoh", "printer"),
    (r"synology", "Synology", "nas"),
    (r"qnap", "QNAP", "nas"),
    (r"western digital", "Western Digital", "nas"),
    (r"hikvision", "Hikvision", "ip-camera"),
    (r"dahua", "Dahua", "ip-camera"),
    (r"axis communications", "Axis", "ip-camera"),
    (r"reolink", "Reolink", "ip-camera"),
    (r"yealink", "Yealink", "voip-phone"),
    (r"grandstream", "Grandstream", "voip-phone"),
    (r"polycom", "Polycom", "voip-phone"),
    (r"snom", "Snom", "voip-phone"),
    (r"microsoft", "Microsoft", "windows-pc"),
    (r"intel corporate|intel corp", "Intel", "windows-pc"),
    (r"realtek", "Realtek", "windows-pc"),
    (r"dell", "Dell", "windows-pc"),
    (r"lenovo", "Lenovo", "windows-pc"),
    (r"micro-star|\bmsi\b", "MSI", "windows-pc"),
    (r"gigabyte|giga-byte", "Gigabyte", "windows-pc"),
    (r"vmware", "VMware", "generic"),
    (r"oracle", "Oracle", "generic"),
]
_COMPILED = [(re.compile(p, re.IGNORECASE), name, hint) for p, name, hint in VENDORS]

# Locally-administered prefixes used by hypervisors (not in the IEEE registry).
EXTRA = {
    "08:00:27": ("Oracle VirtualBox", "generic"),
    "52:54:00": ("QEMU/KVM", "generic"),
    "02:42:AC": ("Docker", "generic"),
}


def short_name(org: str) -> str:
    org = re.sub(r"\s+", " ", org).strip().strip(",")
    org = re.sub(r"[ ,]+(co\.?,? ?ltd\.?|inc\.?|corp(oration)?\.?|llc|gmbh|s\.?p\.?a\.?|ltd\.?|limited|"
                 r"technologies|technology|ag|b\.v\.|s\.a\.)$", "", org, flags=re.IGNORECASE)
    return org[:48]


def main(csv_path: str) -> None:
    out: dict[str, dict[str, str]] = {}
    with open(csv_path, encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            if row.get("Registry") != "MA-L":
                continue
            a = row["Assignment"].strip().upper()
            if len(a) != 6:
                continue
            org = row["Organization Name"].strip()
            vendor, hint = short_name(org), "generic"
            for rx, name, h in _COMPILED:
                if rx.search(org):
                    vendor, hint = name, h
                    break
            out[f"{a[0:2]}:{a[2:4]}:{a[4:6]}"] = {"vendor": vendor, "hint": hint}
    for k, (v, h) in EXTRA.items():
        out.setdefault(k, {"vendor": v, "hint": h})
    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump(dict(sorted(out.items())), fh, ensure_ascii=False, separators=(",", ":"))
    print(f"oui.json: {len(out)} prefissi")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "oui.csv")
