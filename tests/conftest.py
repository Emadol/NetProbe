"""Configurazione pytest: radice del progetto nel path e server TCP di prova."""
from __future__ import annotations

import socket
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "slow: test lenti (scansione completa 1-65535)")


class LocalServer:
    """Server TCP su 127.0.0.1 che invia un eventuale banner e poi chiude."""

    def __init__(self, port: int = 0, banner: bytes = b"", http: bool = False) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        self.banner, self.http = banner, http
        self._stop = threading.Event()
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        self.sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except OSError:
                continue
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        with conn:
            try:
                conn.settimeout(2)
                if self.banner:
                    conn.sendall(self.banner)
                if self.http:
                    conn.recv(4096)
                    body = b"<html><head><title>Pagina di prova</title></head></html>"
                    conn.sendall(b"HTTP/1.0 200 OK\r\nServer: nginx/1.24.0\r\nContent-Length: "
                                 + str(len(body)).encode() + b"\r\n\r\n" + body)
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        self.sock.close()


@pytest.fixture
def local_servers():
    servers: list[LocalServer] = []

    def factory(**kwargs) -> LocalServer:
        srv = LocalServer(**kwargs)
        servers.append(srv)
        return srv

    yield factory
    for srv in servers:
        srv.close()


@pytest.fixture(scope="module")
def three_servers():
    """Tre server su porte alte consecutive libere (per scansioni di un piccolo intervallo)."""
    servers = _bind_cluster(3)
    yield servers
    for srv in servers:
        srv.close()


def _bind_cluster(n: int) -> list[LocalServer]:
    import random

    for _ in range(200):
        base = random.randint(40000, 60000)
        servers: list[LocalServer] = []
        try:
            for i in range(n):
                servers.append(LocalServer(port=base + i * 7))
            return servers
        except OSError:
            for srv in servers:
                srv.close()
    raise RuntimeError("Impossibile trovare porte libere")
