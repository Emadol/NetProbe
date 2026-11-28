from __future__ import annotations

from datetime import datetime

from app.core.adapters import Adapter, guess_kind, list_adapters, normalize_mac, same_subnet
from app.core.device_guess import guess_device
from app.core.fingerprint import (HostInfo, PortInfo, fingerprint_ports, guess_product, lookup_vendor,
                                  parse_arp, sanitize, ttl_family, _mysql_version)
from app.core.netutils import parse_ping
from app.core.portdb import PortDB
from app.core.report import nmap_style_output
from app.core.scanner import ScanResult


def test_fingerprint_local_services(local_servers):
    ssh = local_servers(banner=b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n")
    web = local_servers(http=True)
    silent = local_servers()
    infos = fingerprint_ports("127.0.0.1", [ssh.port, web.port, silent.port], timeout=1.0)
    assert set(infos) == {ssh.port, web.port, silent.port}
    assert infos[ssh.port].product_guess == "OpenSSH 9.6p1 (Ubuntu)"
    assert infos[web.port].http_server == "nginx/1.24.0"
    assert infos[web.port].http_title == "Pagina di prova"
    assert infos[web.port].product_guess == "nginx 1.24.0"
    assert infos[silent.port].banner is None


def test_fingerprint_empty_and_closed():
    assert fingerprint_ports("127.0.0.1", []) == {}
    info = fingerprint_ports("127.0.0.1", [1], timeout=0.5)[1]
    assert info.banner is None and info.product_guess is None


def test_sanitize_and_products():
    assert sanitize(b"220 \x00\x01ProFTPD 1.3.5 Server\r\n") == "220 ProFTPD 1.3.5 Server"
    assert len(sanitize("a" * 1000)) == 300
    assert sanitize(b"\x00\x01") is None
    assert guess_product("220 (vsFTPd 3.0.3)") == "vsftpd 3.0.3"
    assert guess_product("Microsoft-IIS/10.0") == "Microsoft IIS httpd 10.0"
    assert guess_product("Apache/2.4.57 (Debian)") == "Apache httpd 2.4.57 (Debian)"
    assert guess_product("SSH-2.0-OpenSSH_for_Windows_8.1") == "OpenSSH 8.1 (Windows)"
    assert guess_product("RFB 003.008") == "VNC (protocollo RFB 3.8)"
    assert guess_product("+PONG") == "Redis"
    assert guess_product("nothing here") is None
    pkt = b"\x4a\x00\x00\x00\x0a" + b"8.0.36\x00" + b"\x00" * 20
    assert _mysql_version(pkt) == "MySQL 8.0.36"
    pkt = b"\x4a\x00\x00\x00\x0a" + b"5.5.5-10.11.6-MariaDB-0+deb12u1\x00" + b"\x00" * 10
    assert _mysql_version(pkt).startswith("MariaDB 5.5.5-10.11.6")


def test_parse_ping_italian_and_english():
    it = ("Esecuzione di Ping 192.168.1.1 con 32 byte di dati:\r\n"
          "Risposta da 192.168.1.1: byte=32 durata=3ms TTL=64\r\n")
    assert parse_ping(it) == (64, 3.0)
    assert parse_ping("Reply from 127.0.0.1: bytes=32 time<1ms TTL=128") == (128, 0.5)
    assert parse_ping("Richiesta scaduta.") == (None, None)


def test_parse_arp_and_vendor():
    out = ("Interfaccia: 192.168.1.23 --- 0xc\r\n"
           "  Indirizzo Internet    Indirizzo fisico      Tipo\r\n"
           "  192.168.1.1           a4-91-b1-12-34-56     dinamico\r\n"
           "  192.168.1.10          00-11-32-ab-cd-ef     dinamico\r\n")
    assert parse_arp(out, "192.168.1.1") == "A4:91:B1:12:34:56"
    assert parse_arp(out, "192.168.1.10") == "00:11:32:AB:CD:EF"
    assert parse_arp(out, "192.168.1.2") is None
    oui = {"00:11:32": {"vendor": "Synology", "hint": "nas"}, "AA:AA:AA": {"vendor": "X", "hint": "generic"}}
    assert lookup_vendor("00:11:32:AB:CD:EF", oui) == ("Synology", "nas")
    assert lookup_vendor("AA:AA:AA:00:00:01", oui) == ("X", None)
    assert lookup_vendor("DA:A1:19:00:00:01", oui)[0].startswith("MAC privato")
    assert ttl_family(64) == "Linux/Unix/macOS/Android"
    assert ttl_family(128) == "Windows"
    assert ttl_family(255) == "Dispositivo di rete (Cisco/embedded)"


def test_adapters():
    adapters = list_adapters()
    assert adapters and all(a.cidr for a in adapters)
    assert adapters[-1].kind == "loopback"
    assert normalize_mac("aa-bb-cc-dd-ee-ff") == "AA:BB:CC:DD:EE:FF"
    assert guess_kind("Wi-Fi") == "wifi" and guess_kind("vEthernet (WSL)") == "virtual"
    assert guess_kind("Ethernet 2") == "ethernet"
    a = Adapter("Ethernet", "192.168.1.23", "255.255.255.0", "192.168.1.0/24", None, True, 1000, "ethernet")
    assert same_subnet(a, "192.168.1.200") and not same_subnet(a, "192.168.2.1")
    assert not same_subnet(a, "non-un-ip")


def test_report_smoke():
    now = datetime.now()
    result = ScanResult("192.168.1.1", "192.168.1.23", [22, 80, 443], now, now, 12.345, 65535,
                        timeout_used=0.35, closed_count=65530, filtered_count=2)
    host = HostInfo("192.168.1.1", "router.lan", "A4:91:B1:12:34:56", "Technicolor", "router",
                    64, 2.3, "Linux/Unix/macOS/Android")
    infos = {22: PortInfo(22, "SSH-2.0-dropbear_2020.81", None, None, None, None, "Dropbear sshd 2020.81"),
             443: PortInfo(443, None, "nginx", "Login router", "router.lan", "router.lan CA", "nginx")}
    guess = guess_device(result.open_ports, infos, host, None, is_gateway=True)
    text = nmap_style_output(result, host, infos, PortDB(), guess)
    assert text.startswith("Starting NetProbe")
    for expected in ("NetProbe scan report for router.lan (192.168.1.1)",
                     "Host is up (0.0023s latency).",
                     "Not shown: 65530 closed tcp ports (conn-refused), 2 filtered tcp ports",
                     "PORT    STATE SERVICE VERSION",
                     "22/tcp  open  unknown Dropbear sshd 2020.81",
                     "http-title: Login router",
                     "MAC Address: A4:91:B1:12:34:56 (Technicolor)",
                     "Device type: Router / Gateway",
                     "OS guess:",
                     "NetProbe done: 1 IP address (1 host up) scanned in 12.35 seconds"):
        assert expected in text, expected
    # colonne allineate
    rows = [l for l in text.splitlines() if "/tcp" in l]
    assert len({r.index("open") for r in rows}) == 1
    # nessun host/guess: non deve sollevare eccezioni
    empty = ScanResult("10.0.0.9", None, [], now, now, 1.0, 100)
    assert "NetProbe done" in nmap_style_output(empty, None, None, None, None)
