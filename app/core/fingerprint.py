"""Identificazione dei servizi (banner, HTTP, TLS) e informazioni sull'host."""
from __future__ import annotations

import concurrent.futures as cf
import html
import os
import re
import socket
import ssl
import tempfile
import warnings
from dataclasses import dataclass
from typing import Iterable

from .adapters import list_adapters, normalize_mac
from .netutils import IS_WINDOWS, ping, run_hidden


@dataclass
class PortInfo:
    port: int
    banner: str | None
    http_server: str | None
    http_title: str | None
    tls_subject: str | None
    tls_issuer: str | None
    product_guess: str | None


@dataclass
class HostInfo:
    ip: str
    hostname: str | None
    mac: str | None
    vendor: str | None
    vendor_hint: str | None
    ttl: int | None
    latency_ms: float | None
    os_family_ttl: str | None


TLS_PORTS = frozenset({
    443, 465, 563, 585, 636, 853, 989, 990, 992, 993, 994, 995, 1443, 2083, 2087,
    2096, 3269, 4443, 5001, 5061, 5986, 6443, 6697, 7443, 8443, 8531, 8883, 9443, 10443,
})
HTTP_PORTS = frozenset({
    80, 81, 591, 593, 2082, 2086, 2095, 3000, 5000, 5357, 5985, 7000, 7001, 7080,
    8000, 8001, 8008, 8009, 8060, 8069, 8080, 8081, 8082, 8088, 8090, 8123, 8180,
    8181, 8200, 8888, 9000, 9080, 9090, 9091, 9200, 10000, 32400, 49152,
})
# Porte che richiedono una sonda specifica prima di rispondere.
_PROBES: dict[int, bytes] = {
    6379: b"PING\r\n",
    11211: b"version\r\n",
}
_MAX_BANNER = 300
_MAX_READ = 16384
_MAX_WORKERS = 32

_TITLE_RE = re.compile(rb"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_SERVER_RE = re.compile(rb"^Server:\s*(.+?)\r?$", re.IGNORECASE | re.MULTILINE)


# --------------------------------------------------------------- sanitizzazione
def sanitize(data: bytes | str | None, limit: int = _MAX_BANNER) -> str | None:
    """Rende un banner stampabile su una riga, max `limit` caratteri."""
    if data is None:
        return None
    text = data.decode("utf-8", errors="replace") if isinstance(data, bytes) else data
    cleaned = "".join(ch if ch.isprintable() else " " for ch in text.replace("�", " "))
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if not cleaned:
        return None
    return cleaned[: limit - 1] + "…" if len(cleaned) > limit else cleaned


# ------------------------------------------------------------ product guessing
def _mysql_version(raw: bytes) -> str | None:
    """Versione dal pacchetto di handshake MySQL/MariaDB (protocollo 10)."""
    if len(raw) > 6 and raw[4] == 10:
        end = raw.find(b"\x00", 5)
        if end > 5:
            version = raw[5:end].decode("ascii", errors="ignore")
            if re.match(r"^\d+\.\d+", version):
                name = "MariaDB" if "mariadb" in version.lower() else "MySQL"
                return f"{name} {version.split('-')[0] if name == 'MySQL' else version}"
    return None


_PRODUCT_RULES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"SSH-[\d.]+-OpenSSH_for_Windows_([\w.]+)", re.I), "OpenSSH {0} (Windows)"),
    (re.compile(r"SSH-[\d.]+-OpenSSH[_-]([\w.]+)(?:\s+(\w+))?", re.I), "OpenSSH {0}{os}"),
    (re.compile(r"SSH-[\d.]+-dropbear[_-]?([\w.]*)", re.I), "Dropbear sshd {0}"),
    (re.compile(r"SSH-[\d.]+-ROSSSH", re.I), "MikroTik RouterOS sshd"),
    (re.compile(r"SSH-[\d.]+-Cisco-([\w.]+)", re.I), "Cisco SSH {0}"),
    (re.compile(r"SSH-[\d.]+-([\w.\-]+)", re.I), "SSH ({0})"),
    (re.compile(r"Microsoft-IIS/([\d.]+)", re.I), "Microsoft IIS httpd {0}"),
    (re.compile(r"Microsoft-HTTPAPI/([\d.]+)", re.I), "Microsoft HTTPAPI httpd {0} (SSDP/UPnP/WinRM)"),
    (re.compile(r"nginx/?([\d.]*)", re.I), "nginx {0}"),
    (re.compile(r"Apache-Coyote|Tomcat", re.I), "Apache Tomcat"),
    (re.compile(r"Apache/?([\d.]*)\s*(?:\((\w+)\))?", re.I), "Apache httpd {0}{os}"),
    (re.compile(r"lighttpd/?([\d.]*)", re.I), "lighttpd {0}"),
    (re.compile(r"LiteSpeed", re.I), "LiteSpeed httpd"),
    (re.compile(r"openresty/?([\d.]*)", re.I), "OpenResty {0}"),
    (re.compile(r"Caddy", re.I), "Caddy httpd"),
    (re.compile(r"Jetty\(?([\w.\-]*)", re.I), "Jetty {0}"),
    (re.compile(r"Werkzeug/([\d.]+)", re.I), "Werkzeug httpd {0} (Python)"),
    (re.compile(r"uvicorn", re.I), "Uvicorn (Python ASGI)"),
    (re.compile(r"gunicorn/?([\d.]*)", re.I), "Gunicorn {0}"),
    (re.compile(r"mini_httpd/?([\d.]*)", re.I), "mini_httpd {0}"),
    (re.compile(r"micro_httpd|thttpd|GoAhead|Boa/|uc-httpd|Hipcam", re.I), "Web server embedded ({m})"),
    (re.compile(r"RomPager/?([\d.]*)", re.I), "Allegro RomPager {0}"),
    (re.compile(r"MikroTik|RouterOS", re.I), "MikroTik RouterOS"),
    (re.compile(r"FRITZ!Box", re.I), "AVM FRITZ!Box"),
    (re.compile(r"Hikvision|DNVRS-Webs|App-webs", re.I), "Hikvision (web)"),
    (re.compile(r"Dahua|DH_Web", re.I), "Dahua (web)"),
    (re.compile(r"Synology|DiskStation", re.I), "Synology DSM"),
    (re.compile(r"QNAP|QTS", re.I), "QNAP QTS"),
    (re.compile(r"vsFTPd\s*([\d.]*)", re.I), "vsftpd {0}"),
    (re.compile(r"ProFTPD\s*([\d.]*\w*)", re.I), "ProFTPD {0}"),
    (re.compile(r"Pure-FTPd", re.I), "Pure-FTPd"),
    (re.compile(r"FileZilla Server\s*([\d.]*\w*)", re.I), "FileZilla Server {0}"),
    (re.compile(r"Microsoft FTP Service", re.I), "Microsoft ftpd"),
    (re.compile(r"Postfix", re.I), "Postfix smtpd"),
    (re.compile(r"Exim\s*([\d.]*)", re.I), "Exim smtpd {0}"),
    (re.compile(r"Sendmail\s*([\d./]*)", re.I), "Sendmail {0}"),
    (re.compile(r"Microsoft ESMTP|Microsoft Exchange", re.I), "Microsoft Exchange smtpd"),
    (re.compile(r"Dovecot", re.I), "Dovecot"),
    (re.compile(r"Courier", re.I), "Courier mail"),
    (re.compile(r"^RFB 00?(\d)\.00?(\d)", re.I), "VNC (protocollo RFB {0}.{1})"),
    (re.compile(r"RealVNC", re.I), "RealVNC"),
    (re.compile(r"TightVNC", re.I), "TightVNC"),
    (re.compile(r"^\+PONG|-NOAUTH|-DENIED Redis|redis_version:([\d.]+)", re.I), "Redis {0}"),
    (re.compile(r"^VERSION ([\d.]+)", re.I), "Memcached {0}"),
    (re.compile(r"^220.*FTP", re.I), "Server FTP"),
    (re.compile(r"^220.*(?:SMTP|ESMTP)", re.I), "Server SMTP"),
    (re.compile(r"^\+OK", re.I), "Server POP3"),
    (re.compile(r"^\* OK.*IMAP", re.I), "Server IMAP"),
]


def guess_product(*texts: str | None) -> str | None:
    """Indovina prodotto/versione da banner, header Server o soggetto TLS."""
    for text in texts:
        if not text:
            continue
        for pattern, fmt in _PRODUCT_RULES:
            m = pattern.search(text)
            if m:
                return _format_product(fmt, m)
    return None


def _format_product(fmt: str, m: re.Match[str]) -> str:
    groups = [g or "" for g in m.groups()]
    os_part = ""
    if "{os}" in fmt and len(groups) > 1 and groups[1]:
        os_part = f" ({groups[1]})"
    values = groups + [""] * 3
    out = fmt.replace("{os}", os_part).replace("{m}", m.group(0))
    try:
        out = out.format(*values)
    except (IndexError, KeyError):
        pass
    return re.sub(r"\s+", " ", out).strip()


# ------------------------------------------------------------------ socket I/O
def _connect(ip: str, port: int, source_ip: str | None, timeout: float) -> socket.socket:
    if source_ip:
        try:
            return socket.create_connection((ip, port), timeout, source_address=(source_ip, 0))
        except OSError:
            pass
    return socket.create_connection((ip, port), timeout)


def _recv_some(sock: socket.socket, timeout: float, limit: int = _MAX_READ) -> bytes:
    """Legge fino a `limit` byte o fino a timeout/chiusura."""
    sock.settimeout(timeout)
    chunks: list[bytes] = []
    size = 0
    try:
        while size < limit:
            data = sock.recv(min(4096, limit - size))
            if not data:
                break
            chunks.append(data)
            size += len(data)
            sock.settimeout(min(timeout, 0.4))  # dopo i primi byte attendi poco
    except (socket.timeout, OSError):
        pass
    return b"".join(chunks)


def _http_request(ip: str, method: str = "GET") -> bytes:
    return (f"{method} / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: Mozilla/5.0 NetProbe\r\n"
            "Accept: */*\r\nConnection: close\r\n\r\n").encode("ascii")


def _parse_http(raw: bytes) -> tuple[str | None, str | None]:
    """(header Server, <title>) da una risposta HTTP."""
    if not raw.startswith(b"HTTP/"):
        return None, None
    head, _, body = raw.partition(b"\r\n\r\n")
    server_m = _SERVER_RE.search(head)
    server = sanitize(server_m.group(1), 120) if server_m else None
    title_m = _TITLE_RE.search(body)
    title = None
    if title_m:
        title = sanitize(html.unescape(title_m.group(1).decode("utf-8", errors="replace")), 150)
    return server, title


# ---------------------------------------------------------------------- TLS
def _decode_der_cert(der: bytes) -> dict:
    """Decodifica un certificato DER con il parser interno di CPython (via file temporaneo)."""
    try:
        pem = ssl.DER_cert_to_PEM_cert(der)
        fd, path = tempfile.mkstemp(suffix=".pem")
        try:
            with os.fdopen(fd, "w") as fh:
                fh.write(pem)
            return ssl._ssl._test_decode_cert(path)  # type: ignore[attr-defined]
        finally:
            try:
                os.remove(path)
            except OSError:
                pass
    except Exception:
        return {}


def _name_to_str(name: tuple | None) -> str | None:
    if not name:
        return None
    fields: dict[str, str] = {}
    for rdn in name:
        for key, value in rdn:
            fields.setdefault(key, value)
    cn = fields.get("commonName")
    org = fields.get("organizationName")
    if cn and org and org not in cn:
        return sanitize(f"{cn} ({org})", 150)
    return sanitize(cn or org or ", ".join(f"{k}={v}" for k, v in fields.items()), 150)


def _tls_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with warnings.catch_warnings():  # TLS 1.0 deprecato ma utile per apparati vecchi
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        pass
    return ctx


def _probe_tls(ip: str, port: int, source_ip: str | None, timeout: float,
               send_http: bool) -> dict | None:
    """Handshake TLS: soggetto/emittente del certificato ed eventuale risposta HTTP."""
    try:
        raw_sock = _connect(ip, port, source_ip, timeout)
    except OSError:
        return None
    try:
        raw_sock.settimeout(timeout)
        with _tls_context().wrap_socket(raw_sock, server_hostname=None) as tls:
            der = tls.getpeercert(binary_form=True)
            cert = _decode_der_cert(der) if der else {}
            out = {
                "subject": _name_to_str(cert.get("subject")),
                "issuer": _name_to_str(cert.get("issuer")),
                "data": b"",
            }
            if send_http:
                tls.sendall(_http_request(ip))
            out["data"] = _recv_some(tls, timeout)
            return out
    except (OSError, ssl.SSLError, ValueError):
        return None
    finally:
        try:
            raw_sock.close()
        except OSError:
            pass


# ------------------------------------------------------------- plaintext probe
def _probe_plain(ip: str, port: int, source_ip: str | None, timeout: float) -> tuple[bytes, bytes]:
    """(banner passivo, risposta alla sonda attiva). Vuoti se nulla."""
    passive_wait = min(timeout, 0.8 if port in HTTP_PORTS else 2.0)
    try:
        sock = _connect(ip, port, source_ip, timeout)
    except OSError:
        return b"", b""
    with sock:
        banner = _recv_some(sock, passive_wait, 2048)
        if banner and not banner.startswith(b"HTTP/"):
            return banner, b""
        try:
            sock.sendall(_PROBES.get(port, _http_request(ip)))
        except OSError:
            return banner, b""
        return banner, _recv_some(sock, timeout)


def _fingerprint_one(ip: str, port: int, source_ip: str | None, timeout: float) -> PortInfo:
    info = PortInfo(port, None, None, None, None, None, None)
    raw_banner = b""
    if port in TLS_PORTS:
        tls = _probe_tls(ip, port, source_ip, timeout, send_http=True)
        if tls:
            _apply_tls(info, tls)
            raw_banner = tls["data"]
    if not raw_banner and info.tls_subject is None:
        passive, active = _probe_plain(ip, port, source_ip, timeout)
        raw_banner = passive or active
        if not raw_banner or _looks_like_tls_alert(active):
            tls = _probe_tls(ip, port, source_ip, timeout, send_http=True)
            if tls:
                _apply_tls(info, tls)
                raw_banner = tls["data"] or raw_banner
    _apply_banner(info, raw_banner)
    info.product_guess = (_mysql_version(raw_banner)
                          or guess_product(info.banner, info.http_server, info.http_title,
                                           info.tls_subject))
    return info


def _looks_like_tls_alert(data: bytes) -> bool:
    return len(data) >= 3 and data[0] == 0x15 and data[1] == 0x03


def _apply_tls(info: PortInfo, tls: dict) -> None:
    info.tls_subject = tls.get("subject")
    info.tls_issuer = tls.get("issuer")


def _apply_banner(info: PortInfo, raw: bytes) -> None:
    if not raw:
        return
    server, title = _parse_http(raw)
    if raw.startswith(b"HTTP/"):
        info.http_server, info.http_title = server, title
        info.banner = sanitize(raw.split(b"\r\n", 1)[0])
    else:
        info.banner = sanitize(raw)


def fingerprint_ports(ip: str, ports: Iterable[int], source_ip: str | None = None,
                      timeout: float = 2.0) -> dict[int, PortInfo]:
    """Identifica i servizi sulle porte aperte, in parallelo. Non solleva eccezioni."""
    port_list = sorted({int(p) for p in ports})
    results: dict[int, PortInfo] = {}
    if not port_list:
        return results
    with cf.ThreadPoolExecutor(max_workers=min(_MAX_WORKERS, len(port_list))) as pool:
        futures = {pool.submit(_fingerprint_one, ip, p, source_ip, timeout): p for p in port_list}
        for fut in cf.as_completed(futures):
            port = futures[fut]
            try:
                results[port] = fut.result()
            except Exception:
                results[port] = PortInfo(port, None, None, None, None, None, None)
    return dict(sorted(results.items()))


# --------------------------------------------------------------------- host
def ttl_family(ttl: int | None) -> str | None:
    """Famiglia di sistema operativo dedotta dal TTL iniziale osservato."""
    if ttl is None or ttl <= 0:
        return None
    if ttl <= 64:
        return "Linux/Unix/macOS/Android"
    if ttl <= 128:
        return "Windows"
    return "Dispositivo di rete (Cisco/embedded)"


def reverse_dns(ip: str, timeout: float = 2.0) -> str | None:
    """Risoluzione inversa con timeout (eseguita in un thread separato)."""
    pool = cf.ThreadPoolExecutor(max_workers=1)
    try:
        name = pool.submit(socket.gethostbyaddr, ip).result(timeout=timeout)[0]
        return None if name == ip else name
    except Exception:
        return None
    finally:
        pool.shutdown(wait=False)


def parse_arp(output: str, ip: str) -> str | None:
    """MAC associato a `ip` nell'output di `arp -a` (Windows o Unix)."""
    pattern = re.compile(
        rf"(?:^|[\s(]){re.escape(ip)}[\s)]+(?:\S+\s+)?([0-9a-f]{{1,2}}(?:[-:][0-9a-f]{{1,2}}){{5}})",
        re.IGNORECASE | re.MULTILINE,
    )
    m = pattern.search(output)
    if not m:
        return None
    parts = re.split(r"[-:]", m.group(1))
    return normalize_mac("".join(p.zfill(2) for p in parts))


def lookup_mac(ip: str) -> str | None:
    """MAC dell'host: dalla tabella ARP o, se e' un IP locale, dalla scheda."""
    for adapter in list_adapters():
        if adapter.ip == ip:
            return adapter.mac
    return parse_arp(run_hidden(["arp", "-a"] if IS_WINDOWS else ["arp", "-an"], timeout=5), ip)


def lookup_vendor(mac: str | None, oui_db: dict) -> tuple[str | None, str | None]:
    """(produttore, suggerimento tipo dispositivo) dal prefisso OUI."""
    if not mac:
        return None, None
    entry = (oui_db or {}).get(mac[:8].upper())
    if isinstance(entry, dict):
        hint = entry.get("hint")
        return entry.get("vendor"), (None if hint in (None, "", "generic") else hint)
    if isinstance(entry, str):
        return entry, None
    if int(mac[:2], 16) & 0x02:
        return "MAC privato/casuale (amministrato localmente)", None
    return None, None


def probe_host(ip: str, oui_db: dict) -> HostInfo:
    """Informazioni sull'host: DNS inverso, TTL/latenza (ping), MAC e produttore."""
    with cf.ThreadPoolExecutor(max_workers=2) as pool:
        dns_f = pool.submit(reverse_dns, ip)
        ping_f = pool.submit(ping, ip, 1000)
        try:
            ttl, latency = ping_f.result(timeout=8)
        except Exception:
            ttl, latency = None, None
        hostname = dns_f.result()
    try:
        mac = lookup_mac(ip)
    except Exception:
        mac = None
    vendor, hint = lookup_vendor(mac, oui_db)
    return HostInfo(ip=ip, hostname=hostname, mac=mac, vendor=vendor, vendor_hint=hint,
                    ttl=ttl, latency_ms=latency, os_family_ttl=ttl_family(ttl))
