"""Step 5: per-port deep dive plus the device estimate."""
from __future__ import annotations

import customtkinter as ctk

from app.ui import theme as T
from app.ui.icons import LABELS, device_icon

CATEGORY_LABEL = {
    "web": "Web", "remote-access": "Accesso remoto", "file-transfer": "Trasferimento file",
    "email": "Posta elettronica", "database": "Database", "directory": "Directory / autenticazione",
    "name-resolution": "Risoluzione nomi", "network-infrastructure": "Infrastruttura di rete",
    "windows": "Servizi Windows", "printing": "Stampa", "media-streaming": "Streaming multimediale",
    "iot-camera": "IoT / videosorveglianza", "messaging": "Messaggistica", "monitoring": "Monitoraggio",
    "security-vpn": "Sicurezza / VPN", "gaming": "Gioco", "development": "Sviluppo",
    "malware": "Malware / backdoor", "other": "Altro",
}


class DetailsScreen(ctk.CTkFrame):
    def __init__(self, master, app) -> None:
        super().__init__(master, fg_color=T.INK, corner_radius=0)
        self.app = app
        s = app.session
        self.ports = sorted(s.result.open_ports)
        self.rows: dict[int, ctk.CTkFrame] = {}
        self.current: int | None = None

        top = ctk.CTkFrame(self, fg_color="transparent")
        top.pack(fill="x", padx=T.PAD, pady=(20, 12))
        T.ghost_button(top, "Torna ai risultati", lambda: app.show("results"), width=170, height=38
                       ).pack(side="left")
        ctk.CTkLabel(top, text=f"Analisi dettagliata di {s.target}", font=T.h2(), text_color=T.TEXT
                     ).pack(side="left", padx=18)
        from app.ui.screen_results import export_pdf
        pdf_btn = T.primary_button(top, "Scarica report PDF", None, width=200, height=38)
        pdf_btn.configure(command=lambda: export_pdf(app, pdf_btn))
        pdf_btn.pack(side="right")

        body = ctk.CTkFrame(self, fg_color="transparent")
        body.pack(fill="both", expand=True, padx=T.PAD, pady=(0, T.PAD))
        body.grid_columnconfigure(0, weight=0, minsize=340)
        body.grid_columnconfigure(1, weight=1)
        body.grid_rowconfigure(0, weight=1)

        left = ctk.CTkFrame(body, fg_color="transparent", width=340)
        left.grid(row=0, column=0, sticky="nsw", padx=(0, T.GAP))
        self._device_card(left)
        self._port_list(left)

        self.detail = ctk.CTkScrollableFrame(body, fg_color=T.PANEL, corner_radius=T.R_PANEL,
                                             border_width=1, border_color=T.LINE,
                                             scrollbar_button_color=T.LINE)
        self.detail.grid(row=0, column=1, sticky="nsew")

        start = getattr(s, "focus_port", None)
        if self.ports:
            self._select(start if start in self.ports else self.ports[0])
        else:
            self._no_ports()
        app.bind("<Up>", lambda e: self._move(-1))
        app.bind("<Down>", lambda e: self._move(1))

    def dispose(self) -> None:
        self.app.unbind("<Up>")
        self.app.unbind("<Down>")

    # ── left column ──────────────────────────────────────────────────────
    def _device_card(self, parent) -> None:
        g = self.app.session.guess
        kind = getattr(g, "device_type", "unknown")
        card = T.panel(parent, width=340)
        card.pack(fill="x")
        head = ctk.CTkFrame(card, fg_color="transparent")
        head.pack(fill="x", padx=18, pady=(18, 8))
        ctk.CTkLabel(head, text="", image=device_icon(kind, 84)).pack(side="left")
        txt = ctk.CTkFrame(head, fg_color="transparent")
        txt.pack(side="left", padx=14, fill="x", expand=True)
        ctk.CTkLabel(txt, text="Dispositivo stimato", font=T.small(), text_color=T.FAINT, anchor="w"
                     ).pack(fill="x")
        ctk.CTkLabel(txt, text=getattr(g, "label", None) or LABELS.get(kind, "?"), font=T.h3(),
                     text_color=T.TEXT, anchor="w", wraplength=190, justify="left").pack(fill="x")
        ctk.CTkLabel(txt, text=getattr(g, "os_guess", "") or "", font=T.small(), text_color=T.MUTED,
                     anchor="w", wraplength=190, justify="left").pack(fill="x")

        conf = int(getattr(g, "confidence", 0) or 0)
        row = ctk.CTkFrame(card, fg_color="transparent")
        row.pack(fill="x", padx=18)
        ctk.CTkLabel(row, text="Affidabilità", font=T.small(), text_color=T.MUTED).pack(side="left")
        ctk.CTkLabel(row, text=f"{conf}%", font=T.mono(12, "bold"), text_color=T.TEXT).pack(side="right")
        bar = ctk.CTkProgressBar(card, height=6, fg_color=T.RAISED,
                                 progress_color=T.PHOSPHOR if conf >= 60 else T.AMBER)
        bar.set(conf / 100)
        bar.pack(fill="x", padx=18, pady=(4, 10))
        reasons = list(getattr(g, "reasons", []) or [])[:4]
        if reasons:
            ctk.CTkLabel(card, text="\n".join(f"• {r}" for r in reasons), font=T.small(),
                         text_color=T.MUTED, anchor="w", justify="left", wraplength=300
                         ).pack(fill="x", padx=18)
        alts = [a for a in (getattr(g, "alternatives", []) or []) if a[0] != kind][:2]
        if alts:
            ctk.CTkLabel(card, text="Alternative: " + ", ".join(f"{LABELS.get(a, a)} {p}%" for a, p in alts),
                         font=T.small(), text_color=T.FAINT, anchor="w", wraplength=300, justify="left"
                         ).pack(fill="x", padx=18, pady=(6, 0))
        ctk.CTkFrame(card, height=16, fg_color="transparent").pack()

    def _port_list(self, parent) -> None:
        ctk.CTkLabel(parent, text=f"Porte aperte ({len(self.ports)})", font=T.h3(), text_color=T.TEXT,
                     anchor="w").pack(fill="x", pady=(18, 8))
        lst = ctk.CTkScrollableFrame(parent, fg_color=T.PANEL, corner_radius=T.R_PANEL, width=316,
                                     border_width=1, border_color=T.LINE, scrollbar_button_color=T.LINE)
        lst.pack(fill="both", expand=True)
        for p in self.ports:
            e = self.app.portdb.lookup(p)
            row = ctk.CTkFrame(lst, fg_color="transparent", corner_radius=T.R_CONTROL, cursor="hand2", height=44)
            row.pack(fill="x", pady=1)
            dot = ctk.CTkLabel(row, text="●", width=14, font=T.font(13),
                               text_color=T.RISK.get(e.get("risk"), T.AMBER))
            dot.pack(side="left", padx=(12, 8), pady=8)
            num = ctk.CTkLabel(row, text=str(p), font=T.mono(15, "bold"), text_color=T.TEXT, width=64, anchor="w")
            num.pack(side="left")
            svc = ctk.CTkLabel(row, text=e.get("service", "unknown"), font=T.body(), text_color=T.MUTED, anchor="w")
            svc.pack(side="left", fill="x", expand=True)
            for w in (row, dot, num, svc):
                w.bind("<Button-1>", lambda _e=None, port=p: self._select(port))
                w.bind("<Enter>", lambda _e=None, r=row, port=p: port != self.current and r.configure(fg_color=T.RAISED))
                w.bind("<Leave>", lambda _e=None, r=row, port=p: port != self.current and r.configure(fg_color="transparent"))
            self.rows[p] = row

    def _move(self, step: int) -> None:
        if self.current is None or not self.ports:
            return
        i = self.ports.index(self.current) + step
        if 0 <= i < len(self.ports):
            self._select(self.ports[i])

    # ── right column ─────────────────────────────────────────────────────
    def _select(self, port: int) -> None:
        if self.current in self.rows:
            self.rows[self.current].configure(fg_color="transparent")
        self.current = port
        self.rows[port].configure(fg_color=T.RAISED)
        self.app.session.focus_port = port
        self._render(port)

    def _render(self, port: int) -> None:
        for w in self.detail.winfo_children():
            w.destroy()
        db = self.app.portdb
        e = db.lookup(port)
        info = self.app.session.port_infos.get(port)
        risk = e.get("risk", "medium")
        d = self.detail
        pad = dict(padx=26)

        head = ctk.CTkFrame(d, fg_color="transparent")
        head.pack(fill="x", pady=(22, 0), **pad)
        ctk.CTkLabel(head, text=f"{port}", font=T.mono(44, "bold"), text_color=T.RISK.get(risk, T.AMBER)
                     ).pack(side="left")
        ctk.CTkLabel(head, text=f"/{e.get('protocol', 'tcp')}", font=T.mono(20), text_color=T.MUTED
                     ).pack(side="left", anchor="s", pady=(0, 10))
        chips = ctk.CTkFrame(head, fg_color="transparent")
        chips.pack(side="right", anchor="n", pady=(10, 0))
        T.chip(chips, f"Rischio {T.RISK_LABEL.get(risk, risk).lower()}", T.RISK.get(risk, T.AMBER), filled=True
               ).pack(side="right")
        T.chip(chips, CATEGORY_LABEL.get(e.get("category"), e.get("category", "")), T.MUTED).pack(side="right", padx=6)
        T.chip(chips, "Aperta", T.PHOSPHOR).pack(side="right")

        ctk.CTkLabel(d, text=e.get("name") or e.get("service", ""), font=T.h1(), text_color=T.TEXT,
                     anchor="w", justify="left", wraplength=700).pack(fill="x", **pad)
        ctk.CTkLabel(d, text=f"Servizio: {e.get('service', 'unknown')}", font=T.mono(13), text_color=T.MUTED,
                     anchor="w").pack(fill="x", pady=(2, 14), **pad)

        hint = db.malware_hint(port) if hasattr(db, "malware_hint") else None
        if hint:
            warn = ctk.CTkFrame(d, fg_color="#3A1620", corner_radius=T.R_CONTROL, border_width=1,
                                border_color=T.RISK["critical"])
            warn.pack(fill="x", pady=(0, 14), **pad)
            ctk.CTkLabel(warn, text=f"Porta usata anche da malware: {hint.get('name', '')}", font=T.h3(),
                         text_color=T.RISK["critical"], anchor="w").pack(fill="x", padx=16, pady=(12, 2))
            ctk.CTkLabel(warn, text=hint.get("description", ""), font=T.small(), text_color=T.TEXT, anchor="w",
                         justify="left", wraplength=660).pack(fill="x", padx=16, pady=(0, 12))

        self._para(d, "Cos'è", e.get("description"))
        self._observed(d, info)
        self._tags(d, "Software tipici", e.get("common_software"))
        self._tags(d, "Dispositivi che la usano", [LABELS.get(x, x) for x in e.get("typical_devices") or []])
        self._para(d, "Sicurezza, vulnerabilità note e storia", e.get("notes"))
        recs = e.get("recommendations") or []
        if recs:
            self._title(d, "Cosa fare")
            for i, r in enumerate(recs, 1):
                row = ctk.CTkFrame(d, fg_color="transparent")
                row.pack(fill="x", pady=3, **pad)
                ctk.CTkLabel(row, text=str(i), width=24, height=24, corner_radius=12, fg_color=T.RAISED,
                             text_color=T.AMBER, font=T.font(12, "bold")).pack(side="left", anchor="n")
                ctk.CTkLabel(row, text=r, font=T.body(), text_color=T.TEXT, anchor="w", justify="left",
                             wraplength=640).pack(side="left", padx=12, fill="x")
        refs = e.get("references") or []
        if refs:
            self._para(d, "Riferimenti", "   ".join(refs), mono=True)
        self._para(d, "Verifica sul PC che offre il servizio",
                   f"netstat -ano | findstr :{port}", mono=True)
        ctk.CTkFrame(d, height=20, fg_color="transparent").pack()
        try:
            d._parent_canvas.yview_moveto(0)
        except Exception:
            pass

    def _observed(self, d, info) -> None:
        if info is None:
            return
        facts = [("Prodotto rilevato", info.product_guess), ("Server HTTP", info.http_server),
                 ("Titolo pagina", info.http_title), ("Certificato TLS", info.tls_subject),
                 ("Emesso da", info.tls_issuer), ("Banner", info.banner)]
        facts = [(k, v) for k, v in facts if v]
        if not facts:
            return
        self._title(d, "Rilevato su questo dispositivo")
        box = ctk.CTkFrame(d, fg_color=T.INK, corner_radius=T.R_CONTROL, border_width=1, border_color=T.LINE)
        box.pack(fill="x", padx=26, pady=(0, 6))
        box.grid_columnconfigure(1, weight=1)
        for i, (k, v) in enumerate(facts):
            ctk.CTkLabel(box, text=k, font=T.small(), text_color=T.MUTED, anchor="nw"
                         ).grid(row=i, column=0, sticky="nw", padx=(14, 18), pady=6)
            ctk.CTkLabel(box, text=str(v), font=T.mono(13), text_color="#C9F7DA", anchor="w",
                         justify="left", wraplength=520).grid(row=i, column=1, sticky="w", pady=6, padx=(0, 14))

    def _title(self, d, text: str) -> None:
        ctk.CTkLabel(d, text=text, font=T.h3(), text_color=T.AMBER, anchor="w").pack(fill="x", padx=26, pady=(16, 6))

    def _para(self, d, title: str, text: str | None, mono: bool = False) -> None:
        if not text:
            return
        self._title(d, title)
        ctk.CTkLabel(d, text=text, font=T.mono(13) if mono else T.body(), text_color=T.TEXT, anchor="w",
                     justify="left", wraplength=700).pack(fill="x", padx=26)

    def _tags(self, d, title: str, items) -> None:
        items = [i for i in (items or []) if i]
        if not items:
            return
        self._title(d, title)
        row = ctk.CTkFrame(d, fg_color="transparent")
        row.pack(fill="x", padx=26)
        for it in items[:10]:
            T.chip(row, it, T.TEXT).pack(side="left", padx=(0, 6), pady=2)

    def _no_ports(self) -> None:
        d = self.detail
        ctk.CTkLabel(d, text="Nessuna porta aperta da descrivere", font=T.h2(), text_color=T.TEXT
                     ).pack(pady=(60, 8))
        ctk.CTkLabel(d, text="La stima del dispositivo a sinistra si basa su TTL del ping e produttore della "
                             "scheda di rete. Prova un altro indirizzo o controlla che il dispositivo sia acceso.",
                     font=T.body(), text_color=T.MUTED, wraplength=560).pack()
