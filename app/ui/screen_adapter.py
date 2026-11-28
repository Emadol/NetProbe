"""Step 1: choose the network adapter the scan goes out from."""
from __future__ import annotations

import customtkinter as ctk

from app.core.adapters import list_adapters
from app.ui import theme as T

KIND_LABEL = {
    "ethernet": "Ethernet", "wifi": "Wi-Fi", "virtual": "Virtuale",
    "loopback": "Loopback", "other": "Altro",
}


class AdapterScreen(ctk.CTkFrame):
    def __init__(self, master, app) -> None:
        super().__init__(master, fg_color=T.INK, corner_radius=0)
        self.app = app
        self.selected = None
        self.cards: list[tuple[object, ctk.CTkFrame]] = []

        head = ctk.CTkFrame(self, fg_color="transparent")
        head.pack(fill="x", padx=T.PAD, pady=(32, 20))
        ctk.CTkLabel(head, text="Da quale scheda di rete parte la scansione?",
                     font=T.h1(), text_color=T.TEXT, anchor="w").pack(fill="x")
        ctk.CTkLabel(head, text="Scegli la scheda collegata alla rete del dispositivo da analizzare. "
                                "Le schede attive sono in cima.",
                     font=T.body(), text_color=T.MUTED, anchor="w").pack(fill="x", pady=(6, 0))

        self.list = ctk.CTkScrollableFrame(self, fg_color="transparent",
                                           scrollbar_button_color=T.LINE)
        self.list.pack(fill="both", expand=True, padx=T.PAD - 6)
        self.list.grid_columnconfigure((0, 1), weight=1, uniform="col")

        foot = ctk.CTkFrame(self, fg_color="transparent")
        foot.pack(fill="x", padx=T.PAD, pady=20)
        self.hint = ctk.CTkLabel(foot, text="Nessuna scheda selezionata", font=T.body(),
                                 text_color=T.FAINT)
        self.hint.pack(side="left")
        self.next_btn = T.primary_button(foot, "Usa questa scheda", self._continue, width=220)
        self.next_btn.pack(side="right")
        self.next_btn.configure(state="disabled")
        ctk.CTkButton(foot, text="Aggiorna elenco", command=self._populate, width=140, height=44,
                      fg_color="transparent", hover_color=T.RAISED, text_color=T.MUTED,
                      corner_radius=T.R_CONTROL, font=T.font(13)).pack(side="right", padx=12)

        self._populate()

    def _populate(self) -> None:
        for w in self.list.winfo_children():
            w.destroy()
        self.cards.clear()
        try:
            adapters = list_adapters()
        except Exception as exc:  # pragma: no cover - defensive
            adapters = []
            self.hint.configure(text=f"Impossibile leggere le schede: {exc}", text_color=T.RISK["high"])
        if not adapters:
            ctk.CTkLabel(self.list, text="Nessuna scheda IPv4 trovata. Collega il PC a una rete e premi "
                                         "“Aggiorna elenco”.", font=T.body(), text_color=T.MUTED
                         ).grid(row=0, column=0, columnspan=2, sticky="w", padx=6, pady=20)
            return
        for i, ad in enumerate(adapters):
            card = self._card(ad)
            card.grid(row=i // 2, column=i % 2, sticky="nsew", padx=6, pady=6)
            self.cards.append((ad, card))
        prev = self.app.session.adapter
        first_up = next((a for a, _ in self.cards if a.is_up and a.kind != "loopback"), None)
        pick = next((a for a, _ in self.cards if prev and a.name == prev.name), first_up)
        if pick:
            self._select(pick)

    def _card(self, ad) -> ctk.CTkFrame:
        card = ctk.CTkFrame(self.list, fg_color=T.PANEL, corner_radius=T.R_PANEL,
                            border_width=2, border_color=T.LINE, cursor="hand2")
        top = ctk.CTkFrame(card, fg_color="transparent")
        top.pack(fill="x", padx=18, pady=(16, 4))
        ctk.CTkLabel(top, text=ad.name, font=T.h3(), text_color=T.TEXT, anchor="w"
                     ).pack(side="left", fill="x", expand=True)
        status = ("Connessa", T.PHOSPHOR) if ad.is_up else ("Disconnessa", T.FAINT)
        T.chip(top, status[0], status[1]).pack(side="right")
        T.chip(top, KIND_LABEL.get(ad.kind, ad.kind), T.MUTED).pack(side="right", padx=6)

        ctk.CTkLabel(card, text=ad.cidr or ad.ip, font=T.mono(20, "bold"),
                     text_color=T.AMBER if ad.is_up else T.MUTED, anchor="w"
                     ).pack(fill="x", padx=18, pady=(4, 2))
        meta = [f"Maschera {ad.netmask}"]
        if ad.mac:
            meta.append(f"MAC {ad.mac}")
        if ad.speed_mbps:
            meta.append(f"{ad.speed_mbps} Mbit/s")
        ctk.CTkLabel(card, text="     ".join(meta), font=T.small(), text_color=T.MUTED, anchor="w"
                     ).pack(fill="x", padx=18, pady=(0, 16))

        def click(_e=None, a=ad):
            self._select(a)

        def enter(_e=None, c=card, a=ad):
            if a is not self.selected:
                c.configure(fg_color=T.RAISED)

        def leave(_e=None, c=card, a=ad):
            if a is not self.selected:
                c.configure(fg_color=T.PANEL)

        for w in [card, *card.winfo_children(), *top.winfo_children()]:
            w.bind("<Button-1>", click)
            w.bind("<Double-Button-1>", lambda e, a=ad: (self._select(a), self._continue()))
            w.bind("<Enter>", enter)
            w.bind("<Leave>", leave)
        return card

    def _select(self, ad) -> None:
        self.selected = ad
        for a, c in self.cards:
            on = a is ad
            c.configure(border_color=T.AMBER if on else T.LINE, fg_color=T.RAISED if on else T.PANEL)
        self.hint.configure(text=f"Scansione da {ad.name}  ({ad.ip})", text_color=T.TEXT)
        self.next_btn.configure(state="normal")

    def _continue(self) -> None:
        if self.selected is None:
            return
        self.app.session.adapter = self.selected
        self.app.show("target")
