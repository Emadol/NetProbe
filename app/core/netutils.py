"""Utility di rete condivise: comandi di sistema nascosti, ping, ottimizzazioni Winsock."""
from __future__ import annotations

import locale
import re
import socket
import subprocess
import sys

IS_WINDOWS = sys.platform == "win32"

_TTL_RE = re.compile(r"TTL[=:]\s*(\d+)", re.IGNORECASE)
_MS_RE = re.compile(r"[=<]\s*(\d+(?:[.,]\d+)?)\s*ms", re.IGNORECASE)

_SIO_TCP_INITIAL_RTO = 0x98000011
_NO_SYN_RETRANSMISSIONS = 0xFE  # TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS (byte)
_RTO_DEFAULT_RTT = 0xFFFF  # TCP_INITIAL_RTO_UNSPECIFIED_RTT
_ws2 = None  # cache della DLL ws2_32 (caricata alla prima chiamata)
_ws2_failed = False


def run_hidden(args: list[str], timeout: float = 5.0) -> str:
    """Esegue un comando senza aprire finestre console; restituisce stdout ('' su errore)."""
    kwargs: dict = {}
    if IS_WINDOWS:
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    try:
        proc = subprocess.run(
            args, capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL, **kwargs
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return _decode(proc.stdout)


def _decode(data: bytes) -> str:
    for enc in ("utf-8", locale.getpreferredencoding(False), "cp850", "latin-1"):
        try:
            return data.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode("latin-1", errors="replace")


def parse_ping(output: str) -> tuple[int | None, float | None]:
    """Estrae (TTL, latenza ms) dall'output di ping, indipendente dalla lingua."""
    ttl_m = _TTL_RE.search(output)
    ttl = int(ttl_m.group(1)) if ttl_m else None
    if ttl is None:
        return None, None  # nessuna risposta valida
    ms_m = _MS_RE.search(output)
    latency = float(ms_m.group(1).replace(",", ".")) if ms_m else None
    if latency is not None and "<" in output[ms_m.start():ms_m.end()]:
        latency = min(latency, 0.5)  # "durata<1ms"
    return ttl, latency


def ping(ip: str, timeout_ms: int = 1000) -> tuple[int | None, float | None]:
    """Un singolo ping ICMP tramite il comando di sistema: (TTL, latenza ms)."""
    if IS_WINDOWS:
        args = ["ping", "-n", "1", "-w", str(int(timeout_ms)), ip]
    else:
        args = ["ping", "-c", "1", "-W", str(max(1, int(timeout_ms / 1000))), ip]
    return parse_ping(run_hidden(args, timeout=timeout_ms / 1000 + 3))


def _load_winsock() -> tuple | None:
    """Carica (una volta) ws2_32 e i parametri ctypes per SIO_TCP_INITIAL_RTO."""
    global _ws2, _ws2_failed
    if _ws2 is not None or _ws2_failed:
        return _ws2
    try:
        import ctypes
        from ctypes import wintypes

        class _InitialRto(ctypes.Structure):
            _fields_ = [("Rtt", ctypes.c_ushort), ("MaxSynRetransmissions", ctypes.c_ubyte)]

        dll = ctypes.WinDLL("ws2_32")
        params = _InitialRto(_RTO_DEFAULT_RTT, _NO_SYN_RETRANSMISSIONS)
        _ws2 = (dll, ctypes, wintypes, params, ctypes.sizeof(params))
    except Exception:
        _ws2_failed = True
    return _ws2


def disable_syn_retransmissions(sock: socket.socket) -> bool:
    """Su Windows disattiva le ritrasmissioni SYN del socket (SIO_TCP_INITIAL_RTO).

    Senza questa opzione Windows ripete il SYN dopo un RST e una porta chiusa
    impiega ~2 s per risultare rifiutata; con l'opzione il rifiuto e' immediato.
    """
    if not IS_WINDOWS:
        return False
    ws = _load_winsock()
    if ws is None:
        return False
    dll, ctypes, wintypes, params, size = ws
    try:
        returned = wintypes.DWORD()
        rc = dll.WSAIoctl(
            ctypes.c_size_t(sock.fileno()), wintypes.DWORD(_SIO_TCP_INITIAL_RTO),
            ctypes.byref(params), size, None, 0, ctypes.byref(returned), None, None,
        )
        return rc == 0
    except Exception:
        return False
