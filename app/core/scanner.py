"""Scanner TCP connect asincrono (asyncio) eseguito in un thread di background."""
from __future__ import annotations

import asyncio
import errno
import socket
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Iterable

from .common_ports import RTT_PROBE_PORTS, TOP_PORTS
from .netutils import disable_syn_retransmissions, ping

OPEN, CLOSED, TIMEOUT, BUSY, ERROR = "open", "closed", "timeout", "busy", "error"

_MIN_TIMEOUT, _MAX_TIMEOUT, _DEFAULT_TIMEOUT = 0.35, 1.5, 1.0
_MIN_CONCURRENCY = 64
_PROGRESS_INTERVAL = 0.1
_BUSY_WINERRORS = {10055, 10048, 10024}  # ENOBUFS, EADDRINUSE, EMFILE
_BUSY_ERRNOS = {errno.ENOBUFS, errno.EMFILE, errno.EADDRINUSE}
_REFUSED_WINERRORS = {10061, 1225, 10054}
_UNREACHABLE_WINERRORS = {10065, 10051, 1231, 1232, 10060, 121}
# Indirizzo TEST-NET-2 (RFC 5737), mai instradato: se una porta "risponde" qui,
# la connessione e' intercettata localmente (es. scudo posta dell'antivirus).
_SENTINEL_IP = "198.51.100.73"


class ScanError(RuntimeError):
    """Errore previsto con messaggio già adatto all'utente."""


@dataclass
class ScanProgress:
    scanned: int
    total: int
    open_ports: list[int]
    rate: float
    elapsed: float
    done: bool
    error: str | None = None


@dataclass
class ScanResult:
    target: str
    source_ip: str | None
    open_ports: list[int]
    started: datetime
    finished: datetime
    duration: float
    total_scanned: int
    timeout_used: float = 0.0
    closed_count: int = 0
    filtered_count: int = 0
    cancelled: bool = False
    error: str | None = None
    intercepted_ports: list[int] = field(default_factory=list)


@dataclass
class _ScanState:
    pending: deque[int]
    total: int
    scanned: int = 0
    open_ports: set[int] = field(default_factory=set)
    timed_out: set[int] = field(default_factory=set)
    intercepted: set[int] = field(default_factory=set)
    closed: int = 0
    limit: int = 0


def _clamp(value: float, low: float, high: float) -> float:
    return max(low, min(high, value))


def _normalize_ports(ports: Iterable[int]) -> list[int]:
    return sorted({int(p) for p in ports if 1 <= int(p) <= 65535})


def _classify_oserror(exc: OSError) -> str:
    winerror = getattr(exc, "winerror", None)
    if isinstance(exc, ConnectionRefusedError) or winerror in _REFUSED_WINERRORS:
        return CLOSED
    if winerror in _BUSY_WINERRORS or exc.errno in _BUSY_ERRNOS:
        return BUSY
    if winerror in _UNREACHABLE_WINERRORS or isinstance(exc, TimeoutError):
        return TIMEOUT
    if exc.errno in (errno.ECONNREFUSED, errno.ECONNRESET):
        return CLOSED
    return ERROR


class PortScanner:
    """Scansione TCP connect di un host con concorrenza e timeout adattivi."""

    def __init__(
        self,
        target_ip: str,
        source_ip: str | None,
        ports: Iterable[int] = range(1, 65536),
        concurrency: int = 1500,
        timeout: float | None = None,
    ) -> None:
        self.target_ip = target_ip
        self.source_ip = source_ip or None
        self.ports = _normalize_ports(ports)
        self.concurrency = max(1, int(concurrency))
        self.timeout = timeout
        self._cancel = threading.Event()
        self._done = threading.Event()
        self._thread: threading.Thread | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._main_task: asyncio.Task | None = None
        self._result: ScanResult | None = None
        self._bind_ip: str | None = self.source_ip
        self._timeout_used = 0.0
        self._on_progress: Callable[[ScanProgress], None] = lambda _p: None
        self._t0 = 0.0
        self._last_report = 0.0

    # ------------------------------------------------------------------ API
    def start(self, on_progress: Callable[[ScanProgress], None]) -> None:
        """Avvia la scansione in un thread daemon con il proprio event loop."""
        if self._thread is not None:
            raise RuntimeError("Scansione già avviata")
        self._thread = threading.Thread(
            target=self._thread_main, args=(on_progress,), name="NetProbeScanner", daemon=True
        )
        self._thread.start()

    def cancel(self) -> None:
        """Richiede l'annullamento (thread-safe, non bloccante)."""
        self._cancel.set()
        loop, task = self._loop, self._main_task
        if loop is not None and task is not None and not loop.is_closed():
            try:
                loop.call_soon_threadsafe(task.cancel)
            except RuntimeError:
                pass

    def wait(self, timeout: float | None = None) -> bool:
        """Attende la fine della scansione; True se terminata."""
        return self._done.wait(timeout)

    @property
    def is_running(self) -> bool:
        return self._thread is not None and not self._done.is_set()

    @property
    def result(self) -> ScanResult | None:
        """Risultato finale (None finché la scansione non è terminata)."""
        return self._result

    # ------------------------------------------------------------ thread/loop
    def _thread_main(self, on_progress: Callable[[ScanProgress], None]) -> None:
        loop = asyncio.ProactorEventLoop() if sys.platform == "win32" else asyncio.new_event_loop()
        self._loop = loop
        try:
            asyncio.set_event_loop(loop)
            loop.run_until_complete(self._run(on_progress))
        except BaseException as exc:  # ultima difesa: non deve mai propagare
            self._safe_callback(on_progress, ScanProgress(
                0, len(self.ports), [], 0.0, 0.0, True, f"Errore interno dello scanner: {exc}"))
        finally:
            try:
                loop.run_until_complete(loop.shutdown_asyncgens())
            except Exception:
                pass
            loop.close()
            self._done.set()

    @staticmethod
    def _safe_callback(cb: Callable[[ScanProgress], None], progress: ScanProgress) -> None:
        try:
            cb(progress)
        except Exception:
            pass  # un errore nella GUI non deve interrompere la scansione

    async def _run(self, on_progress: Callable[[ScanProgress], None]) -> None:
        started_dt, t0 = datetime.now(), time.perf_counter()
        self._on_progress, self._t0, self._last_report = on_progress, t0, t0
        state = _ScanState(pending=deque(self.ports), total=len(self.ports))
        error: str | None = None
        reporter = asyncio.ensure_future(self._reporter(state))
        self._main_task = asyncio.ensure_future(self._scan(state))
        if self._cancel.is_set():
            self._main_task.cancel()
        try:
            await self._main_task
        except asyncio.CancelledError:
            pass
        except ScanError as exc:
            error = str(exc)
        except Exception as exc:
            error = f"Errore durante la scansione: {exc}"
        finally:
            reporter.cancel()
        elapsed = time.perf_counter() - t0
        self._result = self._build_result(state, started_dt, elapsed, error)
        self._safe_callback(on_progress, self._snapshot(state, t0, done=True, error=error))

    def _build_result(self, state: _ScanState, started: datetime, elapsed: float,
                      error: str | None) -> ScanResult:
        open_ports = sorted(state.open_ports)
        return ScanResult(
            target=self.target_ip, source_ip=self._bind_ip, open_ports=open_ports,
            started=started, finished=datetime.now(), duration=round(elapsed, 3),
            total_scanned=state.scanned, timeout_used=self._timeout_used,
            closed_count=state.closed, filtered_count=len(state.timed_out - state.open_ports),
            cancelled=self._cancel.is_set(), error=error,
            intercepted_ports=sorted(state.intercepted),
        )

    def _snapshot(self, state: _ScanState, t0: float, done: bool = False,
                  error: str | None = None) -> ScanProgress:
        elapsed = time.perf_counter() - t0
        rate = state.scanned / elapsed if elapsed > 0 else 0.0
        if done and self._cancel.is_set() and error is None:
            error = "Scansione annullata dall'utente"
        return ScanProgress(state.scanned, state.total, sorted(state.open_ports),
                            round(rate, 1), round(elapsed, 2), done, error)

    def _maybe_report(self, state: _ScanState) -> None:
        """Invia un aggiornamento se e' passato almeno _PROGRESS_INTERVAL dall'ultimo."""
        now = time.perf_counter()
        if now - self._last_report >= _PROGRESS_INTERVAL:
            self._last_report = now
            self._safe_callback(self._on_progress, self._snapshot(state, self._t0))

    async def _reporter(self, state: _ScanState) -> None:
        """Garantisce aggiornamenti anche quando i worker sono fermi sui timeout."""
        while True:
            await asyncio.sleep(_PROGRESS_INTERVAL)
            self._maybe_report(state)

    # ---------------------------------------------------------------- scan
    async def _scan(self, state: _ScanState) -> None:
        await self._resolve_target()
        self._check_bind()
        timeout = self.timeout if self.timeout else await self._adaptive_timeout()
        self._timeout_used = round(float(timeout), 3)
        await self._pass(state, timeout, fast=True)
        await self._second_pass(state, timeout)
        await self._drop_intercepted(state)

    async def _resolve_target(self) -> None:
        if not self.target_ip or not self.target_ip.strip() or self.target_ip.strip() == "0.0.0.0":
            raise ScanError("Indirizzo di destinazione non valido")
        self.target_ip = self.target_ip.strip()
        try:
            socket.inet_aton(self.target_ip)
        except OSError:
            loop = asyncio.get_running_loop()
            try:
                self.target_ip = await loop.run_in_executor(None, socket.gethostbyname, self.target_ip)
            except OSError as exc:
                raise ScanError(f"Impossibile risolvere l'host '{self.target_ip}'") from exc

    def _check_bind(self) -> None:
        """Verifica che l'IP sorgente sia utilizzabile; altrimenti nessun bind."""
        if not self._bind_ip:
            return
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind((self._bind_ip, 0))
        except OSError:
            self._bind_ip = None

    async def _adaptive_timeout(self) -> float:
        rtts = await asyncio.gather(self._tcp_rtt(), self._ping_rtt())
        valid = [r for r in rtts if r is not None]
        if not valid:
            return _DEFAULT_TIMEOUT
        return round(_clamp(min(valid) * 4, _MIN_TIMEOUT, _MAX_TIMEOUT), 3)

    async def _ping_rtt(self) -> float | None:
        loop = asyncio.get_running_loop()
        try:
            _ttl, ms = await loop.run_in_executor(None, ping, self.target_ip, 1000)
        except Exception:
            return None
        return None if ms is None else max(ms, 0.5) / 1000.0

    async def _tcp_rtt(self) -> float | None:
        async def probe(port: int) -> float | None:
            t = time.perf_counter()
            status = await self._connect(port, 1.0, fast=True)
            return time.perf_counter() - t if status in (OPEN, CLOSED) else None

        results = await asyncio.gather(*(probe(p) for p in RTT_PROBE_PORTS))
        valid = [r for r in results if r is not None]
        return min(valid) if valid else None

    async def _pass(self, state: _ScanState, timeout: float, fast: bool) -> None:
        state.limit = min(self.concurrency, max(1, len(state.pending)))
        workers = [asyncio.ensure_future(self._worker(i, state, timeout, fast))
                   for i in range(state.limit)]
        try:
            await asyncio.gather(*workers)
        finally:
            for w in workers:
                w.cancel()

    async def _worker(self, wid: int, state: _ScanState, timeout: float, fast: bool) -> None:
        while state.pending and wid < state.limit and not self._cancel.is_set():
            port = state.pending.popleft()
            status = await self._connect(port, timeout, fast)
            if status == BUSY:
                state.pending.append(port)
                state.limit = max(_MIN_CONCURRENCY, int(state.limit * 0.7))
                await asyncio.sleep(0.05)
                continue
            self._record(state, port, status, fast)
            self._maybe_report(state)

    @staticmethod
    def _record(state: _ScanState, port: int, status: str, first_pass: bool) -> None:
        if first_pass:
            state.scanned += 1
        if status == OPEN:
            state.open_ports.add(port)
            state.timed_out.discard(port)
        elif status == TIMEOUT:
            state.timed_out.add(port)
        elif status == CLOSED:
            state.closed += 1
            state.timed_out.discard(port)

    async def _second_pass(self, state: _ScanState, timeout: float) -> None:
        """Ricontrolla con timeout più lungo le porte comuni andate in timeout."""
        retry = sorted(p for p in state.timed_out if p in TOP_PORTS)
        if not retry or self._cancel.is_set():
            return
        state.pending = deque(retry)
        await self._pass(state, _clamp(timeout * 3, 1.0, 3.0), fast=False)

    async def _drop_intercepted(self, state: _ScanState) -> None:
        """Scarta le porte che risultano aperte anche verso un IP inesistente.

        Antivirus e proxy locali accettano le connessioni in uscita su alcune porte
        (tipicamente posta: 25, 110, 143, 993...) facendole sembrare aperte su qualsiasi host.
        """
        if not state.open_ports or self.target_ip.startswith("127.") or self._cancel.is_set():
            return
        candidates = sorted(state.open_ports)
        sentinel = PortScanner(_SENTINEL_IP, self._bind_ip, candidates)
        statuses = await asyncio.gather(*(sentinel._connect(p, 0.5, fast=True) for p in candidates))
        for port, status in zip(candidates, statuses):
            if status == OPEN:
                state.open_ports.discard(port)
                state.intercepted.add(port)
                state.timed_out.add(port)  # stato reale sconosciuto: conteggiata come filtrata

    async def _connect(self, port: int, timeout: float, fast: bool) -> str:
        loop = asyncio.get_running_loop()
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        except OSError as exc:
            return _classify_oserror(exc)
        try:
            sock.setblocking(False)
            if self._bind_ip:
                sock.bind((self._bind_ip, 0))
            if fast:
                disable_syn_retransmissions(sock)
            async with asyncio.timeout(timeout):
                await loop.sock_connect(sock, (self.target_ip, port))
            return OPEN
        except asyncio.TimeoutError:
            return TIMEOUT
        except OSError as exc:
            return _classify_oserror(exc)
        finally:
            try:
                sock.close()
            except OSError:
                pass
