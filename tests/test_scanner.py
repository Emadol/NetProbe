from __future__ import annotations

import threading

import pytest

from app.core.scanner import PortScanner, ScanProgress, ScanResult


def _run(scanner: PortScanner, max_wait: float = 120) -> tuple[ScanResult, list[ScanProgress]]:
    updates: list[ScanProgress] = []
    lock = threading.Lock()

    def cb(p: ScanProgress) -> None:
        with lock:
            updates.append(p)

    scanner.start(cb)
    assert scanner.wait(max_wait), "la scansione non e' terminata in tempo"
    assert scanner.result is not None
    return scanner.result, updates


def test_small_range_finds_exactly_test_ports(three_servers):
    ports = [s.port for s in three_servers]
    lo, hi = min(ports) - 5, max(ports) + 5
    result, updates = _run(PortScanner("127.0.0.1", None, ports=range(lo, hi + 1)))
    assert result.open_ports == sorted(ports)
    assert result.total_scanned == hi - lo + 1
    final = updates[-1]
    assert final.done and final.error is None
    assert final.scanned == final.total == hi - lo + 1
    assert sum(1 for u in updates if u.done) == 1
    assert result.closed_count == result.total_scanned - len(ports)


def test_result_is_none_before_start():
    assert PortScanner("127.0.0.1", None, ports=[1]).result is None


def test_explicit_timeout_and_source_ip(three_servers):
    ports = [s.port for s in three_servers]
    result, _ = _run(PortScanner("127.0.0.1", "127.0.0.1", ports=ports + [1, 2], timeout=0.5))
    assert result.open_ports == sorted(ports)
    assert result.source_ip == "127.0.0.1"
    assert result.timeout_used == 0.5


def test_unusable_source_ip_falls_back(three_servers):
    ports = [s.port for s in three_servers]
    result, _ = _run(PortScanner("127.0.0.1", "203.0.113.77", ports=ports, timeout=0.5))
    assert result.open_ports == sorted(ports)
    assert result.source_ip is None


def test_callback_errors_do_not_break_scan(three_servers):
    ports = [s.port for s in three_servers]
    scanner = PortScanner("127.0.0.1", None, ports=ports)

    def bad_cb(_p):
        raise ValueError("errore GUI")

    scanner.start(bad_cb)
    assert scanner.wait(30)
    assert scanner.result.open_ports == sorted(ports)


def test_unresolvable_host_reports_error():
    _, updates = _run(PortScanner("host-inesistente.invalid", None, ports=[80]), 30)
    assert updates[-1].done
    assert updates[-1].error and "risolvere" in updates[-1].error


def test_cancel_stops_scan():
    scanner = PortScanner("127.0.0.1", None, timeout=0.35)
    fired = threading.Event()
    last: list[ScanProgress] = []

    def cb(p: ScanProgress) -> None:
        last.append(p)
        if p.scanned > 2000 and not fired.is_set():
            fired.set()
            scanner.cancel()

    scanner.start(cb)
    assert scanner.wait(60)
    assert scanner.result.cancelled
    assert last[-1].done and last[-1].scanned < 65535
    assert last[-1].error == "Scansione annullata dall'utente"


@pytest.mark.slow
def test_full_scan_localhost(three_servers):
    result, updates = _run(PortScanner("127.0.0.1", None), max_wait=120)
    assert result.total_scanned == 65535
    assert {s.port for s in three_servers} <= set(result.open_ports)
    assert result.duration < 90
    assert updates[-1].done and updates[-1].error is None
    print(f"\nScansione completa di 127.0.0.1: {result.duration:.2f} s, "
          f"{len(result.open_ports)} porte aperte, timeout {result.timeout_used}s")


def test_empty_target_reports_error():
    _, updates = _run(PortScanner("", None, ports=[80]), 30)
    assert updates[-1].done and updates[-1].error == "Indirizzo di destinazione non valido"
