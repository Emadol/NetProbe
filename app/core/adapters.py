"""Enumerazione delle schede di rete IPv4 locali."""
from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass

import psutil

_VIRTUAL_KEYS = (
    "vethernet", "vmware", "virtualbox", "hyper-v", "vbox", "docker", "wsl",
    "tap-", "tun", "vpn", "nordlynx", "wireguard", "openvpn", "wintun", "tailscale", "zerotier", "hamachi", "npcap", "virtual",
)
_WIFI_KEYS = ("wi-fi", "wifi", "wlan", "wireless", "802.11")
_ETH_KEYS = ("ethernet", "eth", "lan", "connessione alla rete locale", "local area connection")


@dataclass
class Adapter:
    name: str
    ip: str
    netmask: str
    cidr: str
    mac: str | None
    is_up: bool
    speed_mbps: int
    kind: str  # "ethernet" | "wifi" | "virtual" | "loopback" | "other"


def normalize_mac(raw: str | None) -> str | None:
    """Normalizza un MAC nel formato AA:BB:CC:DD:EE:FF (None se non valido)."""
    if not raw:
        return None
    hexchars = "".join(c for c in raw if c in "0123456789abcdefABCDEF")
    if len(hexchars) != 12 or set(hexchars) == {"0"}:
        return None
    hexchars = hexchars.upper()
    return ":".join(hexchars[i:i + 2] for i in range(0, 12, 2))


def guess_kind(name: str, ip: str = "") -> str:
    """Indovina il tipo di scheda dal nome (e dall'IP per il loopback)."""
    low = name.lower()
    if "loopback" in low or ip.startswith("127."):
        return "loopback"
    if any(k in low for k in _VIRTUAL_KEYS):
        return "virtual"
    if any(k in low for k in _WIFI_KEYS):
        return "wifi"
    if any(k in low for k in _ETH_KEYS):
        return "ethernet"
    return "other"


def _cidr(ip: str, netmask: str) -> str:
    try:
        return str(ipaddress.IPv4Network(f"{ip}/{netmask}", strict=False))
    except ValueError:
        return f"{ip}/32"


def _mac_for(addrs: list) -> str | None:
    link_family = getattr(psutil, "AF_LINK", None)
    for a in addrs:
        if a.family == link_family:
            return normalize_mac(a.address)
    return None


def _sort_key(a: Adapter) -> tuple:
    kind_rank = {"ethernet": 0, "wifi": 1, "other": 2, "virtual": 3, "loopback": 9}
    return (a.kind == "loopback", not a.is_up, kind_rank.get(a.kind, 5), a.name.lower())


def list_adapters() -> list[Adapter]:
    """Elenca le schede IPv4: attive prima, loopback in fondo."""
    try:
        all_addrs = psutil.net_if_addrs()
        all_stats = psutil.net_if_stats()
    except Exception:
        return []
    result: list[Adapter] = []
    for name, addrs in all_addrs.items():
        stats = all_stats.get(name)
        mac = _mac_for(addrs)
        for a in addrs:
            if a.family != socket.AF_INET or not a.address:
                continue
            if a.address.startswith("169.254."):
                continue  # APIPA: nessun DHCP, inutile per le scansioni
            netmask = a.netmask or "255.255.255.255"
            result.append(Adapter(
                name=name,
                ip=a.address,
                netmask=netmask,
                cidr=_cidr(a.address, netmask),
                mac=mac,
                is_up=bool(stats.isup) if stats else False,
                speed_mbps=int(stats.speed) if stats else 0,
                kind=guess_kind(name, a.address),
            ))
    result.sort(key=_sort_key)
    return result


def same_subnet(adapter: Adapter, target_ip: str) -> bool:
    """True se target_ip appartiene alla sottorete della scheda."""
    try:
        return ipaddress.IPv4Address(target_ip) in ipaddress.IPv4Network(adapter.cidr, strict=False)
    except ValueError:
        return False
