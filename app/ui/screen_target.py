"""Step 2: enter the IPv4 address to scan."""
from __future__ import annotations

import ipaddress
import threading

import customtkinter as ctk

from app.core.adapters import same_subnet
from app.core.device_guess import default_gateway
from app.ui import theme as T


class TargetScreen(ctk.CTkFrame):
    def __init__(self, master, app) -> None:
        super().__init__(master, fg_color=T.INK, corner_radius=0)
        self.app = app
        ad = app.session.adapter

        wrap = ctk.CTkFrame(self, fg_color="transparent")
        wrap.pack(fill="both", expand=True, padx=T.PAD, pady=(32, 0))

        ctk.CTkLabel(wrap, text="Quale dispositivo vuoi analizzare?", font=T.h1(),
                     text_color=T.TEXT, anchor="w").pack(fill="x")
        ctk.CTkLabel(wrap, text="Inserisci l'indirizzo IPv4. NetProbe controllerà tutte le 65.535 porte TCP "
                                "e descriverà ogni servizio trovato.",
                     font=T.body(), text_color=T.MUTED, anchor="w").pack(fill="x", pady=(6, 28))

        box = T.panel(wrap)
        box.pack(fill="x")
        inner = ctk.CTkFrame(box, fg_color="transparent")
        inner.pack(fill="x", padx=24, pady=24)

        ctk.CTkLabel(inner, text="Indirizzo IP", font=T.h3(), text_color=T.TEXT, anchor="w").pack(fill="x")
        row = ctk.CTkFrame(inner, fg_color="transparent")
        row.pack(fill="x", pady=(8, 6))
        self.var = ctk.StringVar(value=app.session.target)
        self.entry = ctk.CTkEntry(row, textvariable=self.var, height=64, font=T.mono(28, "bold"),
                                  fg_color=T.INK, border_color=T.LINE, border_width=2,
                                  corner_radius=T.R_CONTROL, text_color=T.TEXT,
                                  placeholder_text="192.168.1.1", placeholder_text_color=T.FAINT)
        self.entry.pack(side="left", fill="x", expand=True)
        self.go = T.primary_button(row, "Avvia scansione", self._start, width=220, height=64)
        self.go.pack(side="left", padx=(12, 0))

        self.msg = ctk.CTkLabel(inner, text=" ", font=T.small(), text_color=T.MUTED, anchor="w")
        self.msg.pack(fill="x")

        ctk.CTkLabel(inner, text="Suggerimenti", font=T.small(), text_color=T.FAINT, anchor="w"
                     ).pack(fill="x", pady=(14, 6))
        self.quick = ctk.CTkFrame(inner, fg_color="transparent")
        self.quick.pack(fill="x")
        if ad is not None:
            self._quick_chip(f"Questo PC  {ad.ip}", ad.ip)
        self._quick_chip("Loopback  127.0.0.1", "127.0.0.1")
        threading.Thread(target=self._find_gateway, daemon=True).start()

        info = ctk.CTkFrame(wrap, fg_color="transparent")
        info.pack(fill="x", pady=(20, 0))
        if ad is not None:
            ctk.CTkLabel(info, text=f"Scheda: {ad.name}   ·   {ad.cidr or ad.ip}", font=T.body(),
                         text_color=T.MUTED, anchor="w").pack(fill="x")
        ctk.CTkLabel(info, text="Analizza solo dispositivi tuoi o per cui hai un'autorizzazione esplicita: "
                                "la scansione di sistemi altrui può essere illegale.",
                     font=T.small(), text_color=T.FAINT, anchor="w").pack(fill="x", pady=(6, 0))

        foot = ctk.CTkFrame(self, fg_color="transparent")
        foot.pack(fill="x", padx=T.PAD, pady=20)
        T.ghost_button(foot, "Cambia scheda", lambda: app.show("adapter"), width=150).pack(side="left")

        self.var.trace_add("write", lambda *_: self._validate(quiet=True))
        self.entry.bind("<Return>", lambda _e: self._start())
        self.after(80, self.entry.focus_set)
        self._validate(quiet=True)

    def _quick_chip(self, text: str, ip: str) -> None:
        ctk.CTkButton(self.quick, text=text, command=lambda: self.var.set(ip), height=34,
                      width=10, corner_radius=T.R_CHIP, fg_color=T.RAISED, hover_color=T.LINE,
                      text_color=T.TEXT, font=T.mono(13)).pack(side="left", padx=(0, 8))

    def _find_gateway(self) -> None:
        try:
            gw = default_gateway()
        except Exception:
            gw = None
        self.app.session.gateway = gw
        if gw:
            self.after(0, lambda: self.winfo_exists() and self._quick_chip(f"Router  {gw}", gw))

    def _validate(self, quiet: bool = False) -> str | None:
        raw = self.var.get().strip()
        if not raw:
            self.msg.configure(text=" ", text_color=T.MUTED)
            self.entry.configure(border_color=T.LINE)
            return None
        try:
            ip = ipaddress.IPv4Address(raw)
        except ValueError:
            if not quiet or raw.count(".") >= 3:
                self.msg.configure(text="Indirizzo non valido: usa quattro numeri da 0 a 255 separati da punti.",
                                   text_color=T.RISK["critical"])
                self.entry.configure(border_color=T.RISK["critical"])
            return None
        if ip.is_multicast or ip.is_unspecified or ip == ipaddress.IPv4Address("255.255.255.255") \
                or self._is_broadcast(ip):
            self.msg.configure(text="Questo è un indirizzo di broadcast o multicast: inserisci l'IP di un singolo dispositivo.",
                               text_color=T.RISK["high"])
            self.entry.configure(border_color=T.RISK["high"])
            return None
        ad = self.app.session.adapter
        if ad is not None and not ip.is_loopback and not same_subnet(ad, str(ip)):
            self.msg.configure(text="Fuori dalla rete locale della scheda: MAC e produttore non saranno rilevabili.",
                               text_color=T.AMBER)
        elif ip.is_global:
            self.msg.configure(text="Indirizzo pubblico su Internet: assicurati di avere l'autorizzazione.",
                               text_color=T.AMBER)
        else:
            self.msg.configure(text="Indirizzo valido.", text_color=T.PHOSPHOR)
        self.entry.configure(border_color=T.AMBER)
        return str(ip)

    def _is_broadcast(self, ip: ipaddress.IPv4Address) -> bool:
        ad = self.app.session.adapter
        try:
            net = ipaddress.IPv4Network(ad.cidr, strict=False)
        except Exception:
            return False
        return net.prefixlen < 31 and ip in (net.broadcast_address, net.network_address)

    def _start(self) -> None:
        ip = self._validate(quiet=False)
        if ip is None:
            if not self.var.get().strip():
                self.msg.configure(text="Inserisci un indirizzo IP per continuare.", text_color=T.RISK["high"])
            return
        self.app.session.target = ip
        self.app.show("scan")
