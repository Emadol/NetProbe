from __future__ import annotations

from app.core.device_guess import (DEVICE_LABELS, DeviceGuess, guess_device, parse_ipconfig,
                                   parse_route_print)
from app.core.fingerprint import HostInfo, PortInfo


def _host(ttl: int | None = None, vendor: str | None = None, hint: str | None = None,
          mac: str | None = None) -> HostInfo:
    family = None
    if ttl:
        family = ("Linux/Unix/macOS/Android" if ttl <= 64 else "Windows" if ttl <= 128
                  else "Dispositivo di rete (Cisco/embedded)")
    return HostInfo("192.168.1.50", None, mac, vendor, hint, ttl, 1.2 if ttl else None, family)


def _info(port: int, banner: str | None = None, server: str | None = None,
          title: str | None = None) -> PortInfo:
    return PortInfo(port, banner, server, title, None, None, None)


def _check(g: DeviceGuess, dtype: str, min_conf: int = 40) -> None:
    assert g.device_type == dtype, (g.device_type, g.reasons, g.alternatives)
    assert g.label == DEVICE_LABELS[dtype]
    assert min_conf <= g.confidence <= 100
    assert g.reasons and all(isinstance(r, str) for r in g.reasons)


def test_windows_pc():
    ports = [135, 139, 445, 3389, 5357, 49664, 49665]
    g = guess_device(ports, {5357: _info(5357, server="Microsoft-HTTPAPI/2.0")}, _host(128))
    _check(g, "windows-pc", 70)
    assert g.os_guess == "Microsoft Windows"


def test_linux_server_with_ubuntu_banner():
    infos = {22: _info(22, "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6")}
    g = guess_device([22, 111, 2049], infos, _host(64))
    _check(g, "linux-server", 60)
    assert "Ubuntu" in g.os_guess


def test_printer():
    g = guess_device([80, 443, 515, 631, 9100], {80: _info(80, title="HP LaserJet Pro")}, _host(255))
    _check(g, "printer", 60)


def test_hikvision_camera():
    infos = {80: _info(80, server="App-webs/"), 554: _info(554, "RTSP/1.0 401 Unauthorized")}
    g = guess_device([80, 554, 8000], infos, _host(64))
    _check(g, "ip-camera", 70)


def test_router_gateway():
    g = guess_device([53, 80, 443, 1900], {80: _info(80, title="FRITZ!Box")}, _host(64),
                     is_gateway=True)
    _check(g, "router", 70)
    assert g.os_guess == "FRITZ!OS"


def test_synology_nas():
    infos = {5000: _info(5000, title="Synology DiskStation")}
    g = guess_device([139, 445, 5000, 5001], infos, _host(64))
    _check(g, "nas", 60)


def test_iot_and_db_and_web_only():
    _check(guess_device([1883, 80], {}, _host(64)), "iot")
    _check(guess_device([3306, 5432, 22], {}, _host(64)), "database-server")
    _check(guess_device([80, 443], {80: _info(80, server="nginx/1.24")}, None), "web-server")


def test_vendor_hint_is_strong():
    g = guess_device([], {}, _host(64, vendor="Apple", hint="smartphone", mac="AA:BB:CC:00:11:22"))
    _check(g, "smartphone", 20)
    assert g.confidence <= 50
    assert any("firewall" in r for r in g.reasons)


def test_empty_ports_unknown():
    g = guess_device([], {}, _host(None))
    assert g.device_type == "unknown"
    assert g.confidence <= 20
    assert "firewall o spento" in g.reasons[0]


def test_alternatives_sorted():
    g = guess_device([135, 445, 22, 3306], {}, _host(128))
    pcts = [p for _, p in g.alternatives]
    assert pcts == sorted(pcts, reverse=True)


ROUTE_IT = """===========================================================================
Elenco interfacce
 12...aa bb cc dd ee ff ......Intel(R) Wi-Fi 6 AX201 160MHz
===========================================================================

IPv4 Tabella route
===========================================================================
Route attive:
     Indirizzo rete             Mask          Gateway     Interfaccia Metrica
          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.23     35
          0.0.0.0          0.0.0.0        10.0.0.1        10.0.0.5      50
===========================================================================
Route permanenti:
  Nessuna
"""

IPCONFIG_IT = """Scheda LAN wireless Wi-Fi:

   Suffisso DNS specifico per connessione: lan
   Indirizzo IPv6 locale rispetto al collegamento . : fe80::1234%12
   Indirizzo IPv4. . . . . . . . . . . . : 192.168.1.23
   Subnet mask . . . . . . . . . . . . . : 255.255.255.0
   Gateway predefinito . . . . . . . . . : fe80::1%12
                                           192.168.1.1
"""


def test_parse_route_print_lowest_metric():
    assert parse_route_print(ROUTE_IT) == "192.168.1.1"
    assert parse_route_print("nessuna route") is None


def test_parse_ipconfig_italian():
    assert parse_ipconfig(IPCONFIG_IT) == "192.168.1.1"
