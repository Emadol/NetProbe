"""Step 3: the scan itself, behind a Matrix-style code rain."""
from __future__ import annotations

import queue
import random
import threading
import time

import customtkinter as ctk

from app.core.device_guess import default_gateway, guess_device
from app.core.fingerprint import fingerprint_ports, probe_host
from app.core.scanner import PortScanner
from app.ui import theme as T

GLYPHS = "ｱｲｳｴｵｶｷｸｹｺｻｼｽｾｿﾀﾁﾂﾃﾄﾅﾆﾇﾈﾉﾊﾋﾌﾍﾎﾏﾐﾑﾒﾓﾔﾕﾖﾗﾘﾙﾚﾛﾜ0123456789ABCDEF:./<>*"
# colour by age of a glyph in its trail: (age, colour); last entry deletes it
TRAIL = ((0, "#D8FFE6"), (1, "#3DDC84"), (5, "#25A862"), (10, "#18703F"), (15, "#0F4528"))
TRAIL_LEN = 20
CELL = 18
TICK_MS = 55


class MatrixRain(ctk.CTkCanvas):
    def __init__(self, master) -> None:
        super().__init__(master, bg="#05090D", highlightthickness=0)
        self.font = ("MS Gothic", 14)  # has half-width katakana; Cascadia does not
        self.glyphs = GLYPHS
        self.cols: list[dict] = []
        self.running = True
        self._rows = 40
        self.bind("<Configure>", self._resize)
        self.after(TICK_MS, self._tick)

    def _resize(self, e) -> None:
        n = max(1, e.width // CELL)
        while len(self.cols) < n:
            self.cols.append({"x": len(self.cols) * CELL + CELL // 2,
                              "y": random.randint(-40, 0), "speed": random.choice((1, 1, 1, 2)),
                              "items": [], "wait": random.randint(0, 30)})
        self._rows = e.height // CELL + 2

    def _tick(self) -> None:
        if not self.running:
            return
        for col in self.cols:
            if col["wait"] > 0:
                col["wait"] -= 1
                continue
            for _ in range(col["speed"]):
                self._step(col)
        self.after(TICK_MS, self._tick)

    def _step(self, col: dict) -> None:
        items = col["items"]
        if col["y"] < self._rows:
            item = self.create_text(col["x"], col["y"] * CELL, text=random.choice(self.glyphs),
                                    fill=TRAIL[0][1], font=self.font)
            items.insert(0, item)
        col["y"] += 1
        for age, colour in TRAIL[1:]:
            if age < len(items):
                self.itemconfigure(items[age], fill=colour)
        if random.random() < 0.08 and len(items) > 3:
            self.itemconfigure(items[random.randint(2, len(items) - 1)], text=random.choice(self.glyphs))
        while len(items) > TRAIL_LEN:
            self.delete(items.pop())
        if col["y"] >= self._rows and not items:
            col.update(y=random.randint(-20, 0), wait=random.randint(0, 25),
                       speed=random.choice((1, 1, 1, 2)))
        elif col["y"] >= self._rows:
            self.delete(items.pop())

    def stop(self) -> None:
        self.running = False


class ScanScreen(ctk.CTkFrame):
    def __init__(self, master, app) -> None:
        super().__init__(master, fg_color="#05090D", corner_radius=0)
        self.app = app
        self.q: queue.Queue = queue.Queue()
        self.alive = True
        s = app.session
        self.source_ip = s.adapter.ip if s.adapter is not None and s.adapter.kind != "loopback" else None
        if s.target.startswith("127."):
            self.source_ip = None

        self.rain = MatrixRain(self)
        self.rain.place(relx=0, rely=0, relwidth=1, relheight=1)

        card = ctk.CTkFrame(self, fg_color="#0B141D", corner_radius=T.R_PANEL,
                            border_width=1, border_color=T.PHOSPHOR_DIM, width=560)
        card.place(relx=0.5, rely=0.5, anchor="center")
        pad = dict(padx=28)
        ctk.CTkLabel(card, text=f"Scansione di {s.target}", font=T.font(24, "bold", T.DISPLAY),
                     text_color=T.TEXT, anchor="w").pack(fill="x", pady=(24, 0), **pad)
        self.phase = ctk.CTkLabel(card, text="Misuro la latenza del dispositivo…", font=T.body(),
                                  text_color=T.PHOSPHOR, anchor="w")
        self.phase.pack(fill="x", pady=(4, 18), **pad)

        self.counter = ctk.CTkLabel(card, text="0 / 65.535", font=T.mono(34, "bold"),
                                    text_color=T.TEXT, anchor="w")
        self.counter.pack(fill="x", **pad)
        ctk.CTkLabel(card, text="porte TCP controllate", font=T.small(), text_color=T.MUTED,
                     anchor="w").pack(fill="x", **pad)
        self.bar = ctk.CTkProgressBar(card, height=8, corner_radius=4, fg_color=T.RAISED,
                                      progress_color=T.PHOSPHOR, width=500)
        self.bar.set(0)
        self.bar.pack(fill="x", pady=(14, 14), **pad)

        stats = ctk.CTkFrame(card, fg_color="transparent")
        stats.pack(fill="x", **pad)
        self.stat = {}
        for i, (key, label) in enumerate((("rate", "Porte/s"), ("elapsed", "Trascorso"),
                                          ("eta", "Mancante"), ("open", "Aperte"))):
            stats.grid_columnconfigure(i, weight=1, uniform="s")
            cell = ctk.CTkFrame(stats, fg_color="transparent")
            cell.grid(row=0, column=i, sticky="w")
            v = ctk.CTkLabel(cell, text="—", font=T.mono(18, "bold"),
                             text_color=T.PHOSPHOR if key == "open" else T.TEXT, anchor="w")
            v.pack(anchor="w")
            ctk.CTkLabel(cell, text=label, font=T.small(), text_color=T.MUTED).pack(anchor="w")
            self.stat[key] = v

        ctk.CTkLabel(card, text="Porte aperte trovate", font=T.small(), text_color=T.MUTED,
                     anchor="w").pack(fill="x", pady=(18, 4), **pad)
        self.found = ctk.CTkTextbox(card, height=92, fg_color="#05090D", text_color=T.PHOSPHOR,
                                    font=T.mono(13), corner_radius=T.R_CONTROL, border_width=1,
                                    border_color=T.LINE, wrap="word", activate_scrollbars=False)
        self.found.pack(fill="x", **pad)
        self.found.insert("end", "In attesa…")
        self.found.configure(state="disabled")

        self.cancel_btn = T.ghost_button(card, "Annulla scansione", self._cancel, width=180, height=40)
        self.cancel_btn.pack(anchor="e", pady=(18, 24), **pad)

        self._shown_ports: list[int] = []
        self.scanner = PortScanner(s.target, self.source_ip)
        self.scanner.start(self.q.put)
        self.after(60, self._poll)

    # ── scan progress ─────────────────────────────────────────────────────
    def _poll(self) -> None:
        if not self.alive:
            return
        last = None
        try:
            while True:
                last = self.q.get_nowait()
        except queue.Empty:
            pass
        if last is not None:
            self._render(last)
            if last.done:
                if last.error:
                    self._fail(last.error)
                else:
                    self._analyse()
                return
        self.after(60, self._poll)

    def _render(self, p) -> None:
        total = max(p.total, 1)
        self.bar.set(p.scanned / total)
        self.counter.configure(text=f"{p.scanned:,} / {p.total:,}".replace(",", "."))
        if p.scanned:
            self.phase.configure(text="Controllo tutte le porte TCP…")
        self.stat["rate"].configure(text=f"{p.rate:,.0f}".replace(",", "."))
        self.stat["elapsed"].configure(text=_fmt(p.elapsed))
        eta = (p.total - p.scanned) / p.rate if p.rate > 0 else None
        self.stat["eta"].configure(text=_fmt(eta) if eta is not None and not p.done else "—")
        self.stat["open"].configure(text=str(len(p.open_ports)))
        if p.open_ports != self._shown_ports:
            self._shown_ports = list(p.open_ports)
            portdb = self.app.portdb
            text = "   ".join(f"{n}/{portdb.lookup(n).get('service', '?')}" for n in sorted(p.open_ports))
            self._set_found(text or "Nessuna per ora…")

    def _set_found(self, text: str) -> None:
        self.found.configure(state="normal")
        self.found.delete("1.0", "end")
        self.found.insert("end", text)
        self.found.see("end")
        self.found.configure(state="disabled")

    # ── phase 2: fingerprint + device guess ──────────────────────────────
    def _analyse(self) -> None:
        s = self.app.session
        s.result = self.scanner.result
        self.phase.configure(text="Leggo i banner dei servizi e identifico il dispositivo…")
        self.bar.configure(mode="indeterminate")
        self.bar.start()
        self.stat["eta"].configure(text="—")
        self.cancel_btn.configure(state="disabled")

        def work():
            try:
                ports = s.result.open_ports
                infos = fingerprint_ports(s.target, ports, source_ip=self.source_ip) if ports else {}
                host = probe_host(s.target, self.app.oui)
                gw = s.gateway or default_gateway()
                guess = guess_device(ports, infos, host, self.app.portdb, is_gateway=(gw == s.target))
                s.port_infos, s.host, s.guess, s.gateway = infos, host, guess, gw
                self.after(0, self._done)
            except Exception as exc:  # never crash the UI
                self.after(0, lambda e=exc: self._fail(f"Analisi dei servizi non riuscita: {e}"))

        threading.Thread(target=work, daemon=True).start()

    def _done(self) -> None:
        if self.alive:
            self.app.show("results")

    def _fail(self, message: str) -> None:
        if not self.alive:
            return
        self.bar.stop()
        self.bar.configure(mode="determinate", progress_color=T.RISK["critical"])
        self.bar.set(1)
        self.phase.configure(text=message, text_color=T.RISK["critical"])
        self.cancel_btn.configure(text="Torna all'indirizzo", state="normal",
                                  command=lambda: self.app.show("target"))

    def _cancel(self) -> None:
        self.scanner.cancel()
        self.app.show("target")

    def dispose(self) -> None:
        self.alive = False
        self.rain.stop()
        try:
            self.bar.stop()
        except Exception:
            pass
        if self.scanner.result is None:
            self.scanner.cancel()


def _fmt(seconds: float | None) -> str:
    if seconds is None:
        return "—"
    seconds = int(seconds)
    return f"{seconds // 60}:{seconds % 60:02d}"
