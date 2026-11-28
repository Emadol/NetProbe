"""Output testuale in stile Nmap dei risultati di una scansione."""
from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .device_guess import DeviceGuess
    from .fingerprint import HostInfo, PortInfo
    from .portdb import PortDB
    from .scanner import ScanResult

APP_VERSION = "1.0"
_VERSION_MAX = 60


def _fmt_time(dt: datetime | None) -> str:
    dt = dt or datetime.now()
    tz = dt.astimezone().tzname() or ""
    return f"{dt:%Y-%m-%d %H:%M} {tz}".strip()


def _service_name(port: int, portdb: "PortDB | None") -> str:
    if portdb is None:
        return "unknown"
    try:
        return (portdb.lookup(port).get("service") or "unknown").split()[0]
    except Exception:
        return "unknown"


def _version(info: "PortInfo | None") -> str:
    if info is None:
        return ""
    text = info.product_guess or info.http_server or info.banner or ""
    return text if len(text) <= _VERSION_MAX else text[: _VERSION_MAX - 1] + "…"


def _script_lines(info: "PortInfo | None") -> list[str]:
    if info is None:
        return []
    lines: list[str] = []
    if info.http_title:
        lines.append(f"http-title: {info.http_title}")
    if info.tls_subject:
        issuer = f" / Issuer: {info.tls_issuer}" if info.tls_issuer else ""
        lines.append(f"ssl-cert: Subject: {info.tls_subject}{issuer}")
    if info.banner and info.product_guess and info.banner not in (info.product_guess,):
        if not info.banner.startswith("HTTP/"):
            lines.append(f"banner: {info.banner[:120]}")
    return [("|_" if i == len(lines) - 1 else "| ") + line for i, line in enumerate(lines)]


def _port_table(open_ports: list[int], port_infos: dict, portdb: "PortDB | None") -> list[str]:
    rows = [(f"{p}/tcp", "open", _service_name(p, portdb), _version(port_infos.get(p)), p)
            for p in sorted(open_ports)]
    w_port = max([len("PORT")] + [len(r[0]) for r in rows]) + 1
    w_state = len("STATE") + 1
    w_service = max([len("SERVICE")] + [len(r[2]) for r in rows]) + 1
    lines = [f"{'PORT':<{w_port}}{'STATE':<{w_state}}{'SERVICE':<{w_service}}VERSION".rstrip()]
    for port_s, state, service, version, port in rows:
        lines.append(f"{port_s:<{w_port}}{state:<{w_state}}{service:<{w_service}}{version}".rstrip())
        lines.extend(_script_lines(port_infos.get(port)))
    return lines


def _not_shown(result: "ScanResult") -> str | None:
    closed = getattr(result, "closed_count", None)
    filtered = getattr(result, "filtered_count", 0) or 0
    if closed is None:
        closed = max(0, result.total_scanned - len(result.open_ports) - filtered)
    parts = []
    if closed:
        parts.append(f"{closed} closed tcp ports (conn-refused)")
    if filtered:
        parts.append(f"{filtered} filtered tcp ports (no-response)")
    return f"Not shown: {', '.join(parts)}" if parts else None


def nmap_style_output(result: "ScanResult", host: "HostInfo | None",
                      port_infos: dict[int, "PortInfo"] | None, portdb: "PortDB | None",
                      guess: "DeviceGuess | None") -> str:
    """Testo monospazio in stile Nmap con porte, MAC, tipo di dispositivo e OS."""
    port_infos = port_infos or {}
    target = result.target
    hostname = host.hostname if host else None
    lines = [f"Starting NetProbe {APP_VERSION} ( TCP connect scan ) at {_fmt_time(result.started)}"]
    lines.append(f"NetProbe scan report for {hostname} ({target})" if hostname
                 else f"NetProbe scan report for {target}")
    host_up = bool(result.open_ports) or bool(host and (host.latency_ms is not None or host.mac))
    if host and host.latency_ms is not None:
        lines.append(f"Host is up ({host.latency_ms / 1000:.4f}s latency).")
    elif host_up:
        lines.append("Host is up.")
    else:
        lines.append("Host seems down or fully filtered (nessuna risposta).")
    if result.source_ip:
        lines.append(f"Source address: {result.source_ip}")
    not_shown = _not_shown(result)
    if not_shown:
        lines.append(not_shown)
    intercepted = getattr(result, "intercepted_ports", None)
    if intercepted:
        lines.append("Ignored: " + ", ".join(map(str, intercepted))
                     + " (intercettate localmente da antivirus/proxy, non dell'host)")
    if result.open_ports:
        lines.append("")
        lines.extend(_port_table(result.open_ports, port_infos, portdb))
    else:
        lines.append(f"All {result.total_scanned} scanned ports on {target} are closed or filtered")
    lines.append("")
    if host and host.mac:
        lines.append(f"MAC Address: {host.mac} ({host.vendor or 'Unknown'})")
    if guess:
        lines.append(f"Device type: {guess.label} ({guess.device_type})")
        lines.append(f"OS guess: {guess.os_guess} (confidenza {guess.confidence}%)")
        if guess.alternatives:
            alts = ", ".join(f"{name} ({pct}%)" for name, pct in guess.alternatives)
            lines.append(f"Alternative: {alts}")
    if host and host.ttl is not None:
        lines.append(f"Network Distance / TTL: {host.ttl} ({host.os_family_ttl or 'n/d'})")
    lines.append("")
    hosts_up = 1 if host_up else 0
    cancelled = " (scansione annullata)" if getattr(result, "cancelled", False) else ""
    lines.append(f"NetProbe done: 1 IP address ({hosts_up} host up) scanned in "
                 f"{result.duration:.2f} seconds{cancelled}")
    return "\n".join(lines) + "\n"
