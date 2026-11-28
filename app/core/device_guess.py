"""Deduzione del tipo di dispositivo da porte aperte, banner, TTL e produttore."""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from .netutils import IS_WINDOWS, run_hidden

if TYPE_CHECKING:
    from .fingerprint import HostInfo, PortInfo
    from .portdb import PortDB

DEVICE_LABELS: dict[str, str] = {
    "windows-pc": "PC Windows",
    "linux-server": "Server / PC Linux",
    "mac": "Computer Apple (Mac)",
    "router": "Router / Gateway",
    "printer": "Stampante di rete",
    "nas": "NAS / Archiviazione di rete",
    "ip-camera": "Telecamera IP / Videoregistratore",
    "smartphone": "Smartphone / Tablet",
    "iot": "Dispositivo IoT / Domotica",
    "voip-phone": "Telefono VoIP / Centralino",
    "smart-tv": "Smart TV / Media player",
    "game-console": "Console di gioco",
    "firewall": "Firewall / Appliance di sicurezza",
    "switch": "Switch / Access point gestito",
    "database-server": "Server database",
    "web-server": "Server web",
    "mail-server": "Server di posta",
    "unknown": "Dispositivo sconosciuto",
}

# (porta, tipo, peso, motivo)
_PORT_RULES: list[tuple[int, str, float, str]] = [
    (135, "windows-pc", 3, "Porta 135 (RPC Microsoft) aperta: tipica di Windows"),
    (139, "windows-pc", 1.5, "Porta 139 (NetBIOS) aperta: condivisione file Windows/Samba"),
    (445, "windows-pc", 2.5, "Porta 445 (SMB) aperta: condivisione file Windows"),
    (3389, "windows-pc", 3, "Porta 3389 (Desktop remoto RDP) aperta: tipica di Windows"),
    (5357, "windows-pc", 3, "Porta 5357 (WSDAPI) aperta: individuazione rete di Windows"),
    (5040, "windows-pc", 2, "Porta 5040 aperta: servizio CDP di Windows"),
    (7680, "windows-pc", 2, "Porta 7680 aperta: Ottimizzazione recapito di Windows Update"),
    (5985, "windows-pc", 2, "Porta 5985 (WinRM) aperta: gestione remota Windows"),
    (5986, "windows-pc", 2, "Porta 5986 (WinRM HTTPS) aperta: gestione remota Windows"),
    (22, "linux-server", 2.5, "Porta 22 (SSH) aperta: tipica di server Linux/Unix"),
    (111, "linux-server", 3, "Porta 111 (rpcbind) aperta: tipica di Linux/Unix"),
    (2049, "linux-server", 2.5, "Porta 2049 (NFS) aperta: condivisione file Unix"),
    (10000, "linux-server", 1.5, "Porta 10000 (Webmin) aperta"),
    (548, "mac", 4, "Porta 548 (AFP) aperta: condivisione file Apple"),
    (3283, "mac", 3, "Porta 3283 (Apple Remote Desktop) aperta"),
    (7000, "mac", 1.5, "Porta 7000 (AirPlay) aperta: dispositivo Apple"),
    (62078, "smartphone", 6, "Porta 62078 (iPhone lockdown/sync) aperta: iPhone o iPad"),
    (53, "router", 3, "Porta 53 (DNS) aperta: tipica di router/gateway"),
    (1900, "router", 2, "Porta 1900 (UPnP) aperta: tipica di router"),
    (7547, "router", 4, "Porta 7547 (TR-069) aperta: router gestito dal provider"),
    (8291, "router", 5, "Porta 8291 (Winbox) aperta: router MikroTik"),
    (8728, "router", 4, "Porta 8728 (API RouterOS) aperta: router MikroTik"),
    (23, "router", 1, "Porta 23 (Telnet) aperta: tipica di apparati di rete"),
    (9100, "printer", 6, "Porta 9100 (stampa RAW/JetDirect) aperta: stampante"),
    (515, "printer", 4, "Porta 515 (LPD) aperta: stampante"),
    (631, "printer", 4, "Porta 631 (IPP) aperta: stampante o server di stampa"),
    (5000, "nas", 1.5, "Porta 5000 aperta: interfaccia web tipica di NAS (es. Synology)"),
    (5001, "nas", 2, "Porta 5001 aperta: interfaccia HTTPS tipica di NAS Synology"),
    (873, "nas", 2, "Porta 873 (rsync) aperta: backup/NAS"),
    (3260, "nas", 3, "Porta 3260 (iSCSI) aperta: archiviazione di rete"),
    (554, "ip-camera", 5, "Porta 554 (RTSP) aperta: flusso video di telecamera"),
    (8554, "ip-camera", 4, "Porta 8554 (RTSP alternativo) aperta: telecamera"),
    (8000, "ip-camera", 1.5, "Porta 8000 aperta: SDK Hikvision o server web alternativo"),
    (37777, "ip-camera", 6, "Porta 37777 aperta: protocollo proprietario Dahua (DVR/NVR)"),
    (34567, "ip-camera", 6, "Porta 34567 aperta: DVR/telecamera XMEye"),
    (8899, "ip-camera", 2, "Porta 8899 aperta: ONVIF su telecamere economiche"),
    (5060, "voip-phone", 5, "Porta 5060 (SIP) aperta: telefono o centralino VoIP"),
    (5061, "voip-phone", 4, "Porta 5061 (SIP TLS) aperta: telefonia VoIP"),
    (8008, "smart-tv", 4, "Porta 8008 aperta: Google Cast/Chromecast"),
    (8009, "smart-tv", 4, "Porta 8009 aperta: Google Cast/Chromecast"),
    (7000, "smart-tv", 1.5, "Porta 7000 (AirPlay) aperta: Apple TV o TV compatibile"),
    (9080, "smart-tv", 2, "Porta 9080 aperta: servizio tipico di smart TV"),
    (8001, "smart-tv", 2, "Porta 8001 aperta: API Samsung Smart TV"),
    (8002, "smart-tv", 2, "Porta 8002 aperta: API Samsung Smart TV"),
    (1925, "smart-tv", 4, "Porta 1925 aperta: API JointSpace TV Philips"),
    (1926, "smart-tv", 4, "Porta 1926 aperta: API JointSpace TV Philips"),
    (3001, "smart-tv", 1.5, "Porta 3001 aperta: LG webOS"),
    (1883, "iot", 5, "Porta 1883 (MQTT) aperta: domotica/IoT"),
    (8883, "iot", 4, "Porta 8883 (MQTT TLS) aperta: domotica/IoT"),
    (5683, "iot", 4, "Porta 5683 (CoAP) aperta: dispositivo IoT"),
    (6668, "iot", 5, "Porta 6668 aperta: dispositivo smart Tuya/Smart Life"),
    (8123, "iot", 3, "Porta 8123 aperta: Home Assistant"),
    (3306, "database-server", 4, "Porta 3306 (MySQL/MariaDB) aperta"),
    (5432, "database-server", 4, "Porta 5432 (PostgreSQL) aperta"),
    (1433, "database-server", 4, "Porta 1433 (Microsoft SQL Server) aperta"),
    (1521, "database-server", 4, "Porta 1521 (Oracle) aperta"),
    (27017, "database-server", 4, "Porta 27017 (MongoDB) aperta"),
    (6379, "database-server", 3.5, "Porta 6379 (Redis) aperta"),
    (9200, "database-server", 3, "Porta 9200 (Elasticsearch) aperta"),
    (5984, "database-server", 3, "Porta 5984 (CouchDB) aperta"),
    (25, "mail-server", 3, "Porta 25 (SMTP) aperta: server di posta"),
    (110, "mail-server", 2.5, "Porta 110 (POP3) aperta: server di posta"),
    (143, "mail-server", 2.5, "Porta 143 (IMAP) aperta: server di posta"),
    (587, "mail-server", 2.5, "Porta 587 (invio posta) aperta: server di posta"),
    (465, "mail-server", 2, "Porta 465 (SMTPS) aperta: server di posta"),
    (993, "mail-server", 2.5, "Porta 993 (IMAPS) aperta: server di posta"),
    (995, "mail-server", 2, "Porta 995 (POP3S) aperta: server di posta"),
    (3074, "game-console", 3, "Porta 3074 aperta: Xbox Live"),
    (9295, "game-console", 4, "Porta 9295 aperta: PlayStation Remote Play"),
    (9296, "game-console", 4, "Porta 9296 aperta: PlayStation Remote Play"),
    (4433, "firewall", 1.5, "Porta 4433 aperta: interfaccia VPN/SSL di firewall"),
    (10443, "firewall", 2, "Porta 10443 aperta: VPN SSL tipica di firewall (es. Fortinet)"),
]

# (regex sul testo dei banner, tipo, peso, motivo, os)
_BANNER_RULES: list[tuple[str, str, float, str, str | None]] = [
    (r"hikvision|dnvrs-webs|app-webs", "ip-camera", 7, "Banner Hikvision rilevato", "Firmware Hikvision"),
    (r"dahua|dh_web", "ip-camera", 7, "Banner Dahua rilevato", "Firmware Dahua"),
    (r"\b(ip ?cam|ipcamera|webcam|nvr|dvr|network camera|netsurveillance|xmeye)\b", "ip-camera", 4,
     "Pagina web di telecamera/videoregistratore", None),
    (r"routeros|mikrotik", "router", 7, "Banner MikroTik RouterOS rilevato", "MikroTik RouterOS"),
    (r"fritz!?box", "router", 7, "Interfaccia AVM FRITZ!Box rilevata", "FRITZ!OS"),
    (r"openwrt|luci", "router", 6, "Interfaccia OpenWrt/LuCI rilevata", "OpenWrt (Linux)"),
    (r"dd-wrt", "router", 6, "Firmware DD-WRT rilevato", "DD-WRT (Linux)"),
    (r"\b(router|gateway|modem|technicolor|vodafone station|tim hub|zyxel|draytek|tp-link|netgear|"
     r"linksys|asuswrt|ubiquiti|unifi|edgeos|zte|huawei|sagemcom|homenet|livebox)\b", "router", 3, "Interfaccia web di router/modem", None),
    (r"synology|diskstation", "nas", 8, "Banner Synology DSM rilevato", "Synology DSM (Linux)"),
    (r"\bqnap\b|\bqts\b", "nas", 8, "Banner QNAP rilevato", "QNAP QTS (Linux)"),
    (r"truenas|freenas|openmediavault|unraid|readynas|wd ?my ?cloud", "nas", 7, "Interfaccia NAS rilevata", None),
    (r"pfsense|opnsense|fortigate|fortinet|sonicwall|sophos|watchguard|checkpoint|palo alto",
     "firewall", 8, "Interfaccia di firewall rilevata", None),
    (r"\bcisco\b", "switch", 3, "Banner Cisco rilevato", "Cisco IOS"),
    (r"procurve|aruba|jetstream|prosafe|smart switch|managed switch", "switch", 5,
     "Interfaccia di switch gestito rilevata", None),
    (r"\bcups\b", "printer", 4, "Server di stampa CUPS rilevato", None),
    (r"laserjet|officejet|deskjet|jetdirect|epson|brother|kyocera|lexmark|xerox|ricoh|"
     r"\bcanon\b|konica|\bprinter\b|stampante", "printer", 5, "Interfaccia web di stampante", None),
    (r"chromecast|google ?cast", "smart-tv", 6, "Google Cast rilevato", None),
    (r"tizen|webos|bravia|\broku\b|android ?tv|smart ?tv|airtunes", "smart-tv", 5,
     "Servizio di smart TV/media player rilevato", None),
    (r"shelly|tasmota|esphome|esp8266|esp32|tuya|sonoff|home ?assistant|hue bridge", "iot", 6,
     "Dispositivo domotico/IoT rilevato", None),
    (r"asterisk|freepbx|yealink|grandstream|snom|polycom|3cx|gigaset", "voip-phone", 6,
     "Apparato VoIP rilevato", None),
    (r"playstation|xbox|nintendo", "game-console", 7, "Console di gioco rilevata", None),
    (r"postfix|exim|dovecot|microsoft exchange|esmtp|courier", "mail-server", 3,
     "Software di posta rilevato", None),
    (r"ubuntu", "linux-server", 3, "Banner Ubuntu rilevato", "Linux (Ubuntu)"),
    (r"debian|raspbian", "linux-server", 3, "Banner Debian rilevato", "Linux (Debian)"),
    (r"centos|red ?hat|rhel|fedora|rocky|almalinux|suse", "linux-server", 3,
     "Distribuzione Linux rilevata nei banner", "Linux"),
    (r"microsoft|windows|\biis\b", "windows-pc", 3, "Software Microsoft rilevato nei banner",
     "Microsoft Windows"),
    (r"mac ?os|darwin|apple", "mac", 3, "Riferimenti Apple/macOS nei banner", "Apple macOS"),
]
_COMPILED_BANNER_RULES = [(re.compile(p, re.I), t, w, r, o) for p, t, w, r, o in _BANNER_RULES]

_DEFAULT_OS: dict[str, str] = {
    "windows-pc": "Microsoft Windows",
    "linux-server": "Linux",
    "mac": "Apple macOS",
    "router": "Firmware embedded (spesso Linux)",
    "printer": "Firmware della stampante",
    "nas": "Sistema NAS (Linux)",
    "ip-camera": "Firmware embedded (Linux)",
    "iot": "Firmware embedded",
    "voip-phone": "Firmware embedded",
    "smart-tv": "Sistema TV (Linux/Android TV/Tizen/webOS)",
    "game-console": "Sistema della console",
    "firewall": "Sistema firewall dedicato",
    "switch": "Firmware di rete",
    "database-server": "Server (Linux o Windows)",
    "web-server": "Server (Linux o Windows)",
    "mail-server": "Server (Linux o Windows)",
}
_WEB_PORTS = frozenset({80, 443, 8080, 8443, 8000, 8888})


@dataclass
class DeviceGuess:
    device_type: str
    label: str
    os_guess: str
    confidence: int
    reasons: list[str]
    alternatives: list[tuple[str, int]]


@dataclass
class _Scores:
    score: dict[str, float] = field(default_factory=dict)
    reasons: dict[str, list[str]] = field(default_factory=dict)
    os_hints: list[str] = field(default_factory=list)
    general: list[str] = field(default_factory=list)

    def add(self, dtype: str, weight: float, reason: str | None = None) -> None:
        self.score[dtype] = self.score.get(dtype, 0.0) + weight
        if reason and weight > 0:
            bucket = self.reasons.setdefault(dtype, [])
            if reason not in bucket:
                bucket.append(reason)


# ------------------------------------------------------------------ evidenze
def _banner_text(port_infos: dict[int, "PortInfo"] | None) -> str:
    parts: list[str] = []
    for info in (port_infos or {}).values():
        parts += [info.banner or "", info.http_server or "", info.http_title or "",
                  info.tls_subject or "", info.tls_issuer or "", info.product_guess or ""]
    return " | ".join(p for p in parts if p)


def _score_ports(s: _Scores, ports: set[int]) -> None:
    for port, dtype, weight, reason in _PORT_RULES:
        if port in ports:
            s.add(dtype, weight, reason)
    dynamic_rpc = [p for p in ports if 49664 <= p <= 49680]
    if len(dynamic_rpc) >= 2:
        s.add("windows-pc", 2, "Porte RPC dinamiche 49664+ aperte: tipiche di Windows")
    if 22 in ports and (111 in ports or 2049 in ports):
        s.add("linux-server", 2, "Combinazione SSH + RPC/NFS: server Unix")
    if 53 in ports and ports & {80, 443}:
        s.add("router", 2, "DNS e interfaccia web insieme: tipico di router domestici")
    if {139, 445} <= ports and ports & {5000, 5001}:
        s.add("nas", 3, "Condivisione SMB con interfaccia web su 5000/5001: tipico di NAS")
    if ports and ports <= _WEB_PORTS:
        s.add("web-server", 4, "Sono aperte solo porte web (HTTP/HTTPS)")
    elif ports & {80, 443}:
        s.add("web-server", 0.5)


def _score_banners(s: _Scores, text: str) -> None:
    if not text:
        return
    for pattern, dtype, weight, reason, os_name in _COMPILED_BANNER_RULES:
        if pattern.search(text):
            s.add(dtype, weight, reason)
            if os_name:
                s.os_hints.append(os_name)


def _score_ttl(s: _Scores, host: "HostInfo | None") -> None:
    family = host.os_family_ttl if host else None
    if not family:
        return
    s.general.append(f"TTL {host.ttl}: sistema di tipo {family}")
    if family == "Windows":
        s.add("windows-pc", 2.5, f"TTL {host.ttl} compatibile con Windows")
        for t in ("linux-server", "router", "nas", "ip-camera", "iot", "mac", "smartphone"):
            s.add(t, -1)
    elif family.startswith("Linux"):
        for t in ("linux-server", "router", "nas", "ip-camera", "iot", "mac", "smartphone",
                  "smart-tv", "printer"):
            s.add(t, 0.5, f"TTL {host.ttl} compatibile con Linux/Unix")
        s.add("windows-pc", -2)
    else:
        for t, w in (("router", 2), ("switch", 2), ("firewall", 1.5), ("printer", 1)):
            s.add(t, w, f"TTL {host.ttl} tipico di apparati di rete")
        s.add("windows-pc", -2)


def _score_vendor(s: _Scores, host: "HostInfo | None") -> None:
    if not host or not host.vendor:
        return
    if host.vendor_hint and host.vendor_hint in DEVICE_LABELS:
        s.add(host.vendor_hint, 6, f"Produttore della scheda di rete: {host.vendor} "
                                   f"(tipico di: {DEVICE_LABELS[host.vendor_hint]})")
    elif host.vendor.startswith("MAC privato"):
        s.add("smartphone", 2, "Indirizzo MAC casuale: tipico di smartphone con Wi-Fi privato")
    else:
        s.general.append(f"Produttore della scheda di rete: {host.vendor}")


# --------------------------------------------------------------- risultato
def _confidence(top: float, second: float, has_ports: bool) -> int:
    if top <= 0:
        return 10
    margin = max(0.0, (top - max(second, 0.0)) / top)
    strength = min(1.0, top / 12.0)
    conf = 100 * (0.2 + 0.45 * margin + 0.35 * strength)
    if not has_ports:
        conf = min(conf, 50)
    return int(max(5, min(97, round(conf))))


def _os_guess(dtype: str, s: _Scores, host: "HostInfo | None", ports: set[int],
              vendor: str | None) -> str:
    if dtype == "smartphone":
        if 62078 in ports or (vendor or "").lower().startswith("apple"):
            return "Apple iOS / iPadOS"
        return "Android (probabile)"
    for hint in s.os_hints:
        type_os = _DEFAULT_OS.get(dtype, "")
        if dtype in ("linux-server", "router", "nas", "ip-camera", "switch") or hint in type_os:
            if not (dtype == "windows-pc" and "Linux" in hint):
                return hint
    if dtype in _DEFAULT_OS:
        return _DEFAULT_OS[dtype]
    if host and host.os_family_ttl:
        return f"{host.os_family_ttl} (dal TTL)"
    return "Sconosciuto"


def guess_device(open_ports: list[int], port_infos: dict[int, "PortInfo"], host: "HostInfo",
                 portdb: "PortDB | None" = None, is_gateway: bool = False) -> DeviceGuess:
    """Punteggio pesato su porte, banner, TTL, produttore e ruolo di gateway."""
    ports = set(open_ports or [])
    s = _Scores()
    _score_ports(s, ports)
    _score_banners(s, _banner_text(port_infos))
    _score_ttl(s, host)
    _score_vendor(s, host)
    if is_gateway:
        s.add("router", 6, "L'host e' il gateway predefinito della rete")
    _score_portdb_devices(s, ports, portdb)

    ranked = sorted(((t, v) for t, v in s.score.items() if v > 0), key=lambda kv: -kv[1])
    if not ranked:
        return _unknown(ports, host, s)
    top_type, top = ranked[0]
    second = ranked[1][1] if len(ranked) > 1 else 0.0
    confidence = _confidence(top, second, bool(ports))
    reasons = list(s.reasons.get(top_type, []))[:6] + s.general
    if not ports:
        reasons.append("Nessuna porta TCP aperta: host protetto da firewall o servizi disattivati")
    total = sum(v for _, v in ranked)
    alternatives = [(DEVICE_LABELS[t], int(round(100 * v / total))) for t, v in ranked[1:4]]
    vendor = host.vendor if host else None
    return DeviceGuess(top_type, DEVICE_LABELS[top_type], _os_guess(top_type, s, host, ports, vendor),
                       confidence, reasons, alternatives)


def _score_portdb_devices(s: _Scores, ports: set[int], portdb: "PortDB | None") -> None:
    """Piccolo contributo dai `typical_devices` del database delle porte."""
    if portdb is None:
        return
    for port in ports:
        try:
            devices = portdb.lookup(port).get("typical_devices") or []
        except Exception:
            continue
        for dev in devices:
            if dev in DEVICE_LABELS and dev != "unknown":
                s.add(dev, 0.3)


def _unknown(ports: set[int], host: "HostInfo | None", s: _Scores) -> DeviceGuess:
    if ports:
        reasons = ["Le porte aperte non corrispondono a firme note"]
    else:
        reasons = ["Nessuna porta TCP aperta: host protetto da firewall o spento"]
    reasons += s.general
    os_guess = f"{host.os_family_ttl} (dal TTL)" if host and host.os_family_ttl else "Sconosciuto"
    return DeviceGuess("unknown", DEVICE_LABELS["unknown"], os_guess, 10, reasons, [])


# ----------------------------------------------------------------- gateway
_ROUTE_RE = re.compile(
    r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+(\d+)", re.MULTILINE)
_IPCONFIG_GW_RE = re.compile(
    r"(?:gateway|passerelle|puerta de enlace)[^:\r\n]*:\s*(?:[0-9a-f:%.]+\s+)*?(\d{1,3}(?:\.\d{1,3}){3})",
    re.IGNORECASE)
_gateway_cache: tuple[float, str | None] | None = None
_GATEWAY_TTL = 30.0


def parse_route_print(output: str) -> str | None:
    """Gateway con metrica minima dall'output di `route print -4 0.0.0.0`."""
    routes = [(int(m.group(2)), m.group(1)) for m in _ROUTE_RE.finditer(output)
              if m.group(1) != "0.0.0.0"]
    return min(routes)[1] if routes else None


def parse_ipconfig(output: str) -> str | None:
    for m in _IPCONFIG_GW_RE.finditer(output):
        if m.group(1) != "0.0.0.0":
            return m.group(1)
    return None


def default_gateway() -> str | None:
    """Gateway IPv4 predefinito (cache di 30 s). None se non determinabile."""
    global _gateway_cache
    now = time.monotonic()
    if _gateway_cache and now - _gateway_cache[0] < _GATEWAY_TTL:
        return _gateway_cache[1]
    gw: str | None = None
    try:
        if IS_WINDOWS:
            gw = parse_route_print(run_hidden(["route", "print", "-4", "0.0.0.0"], timeout=5))
            if gw is None:
                gw = parse_ipconfig(run_hidden(["ipconfig"], timeout=5))
        else:
            out = run_hidden(["ip", "route", "show", "default"], timeout=5)
            m = re.search(r"default via (\d{1,3}(?:\.\d{1,3}){3})", out)
            gw = m.group(1) if m else None
    except Exception:
        gw = None
    _gateway_cache = (now, gw)
    return gw
