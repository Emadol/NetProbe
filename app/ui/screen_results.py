"""Step 4: Zenmap-style overview of the scan."""
from __future__ import annotations

import tkinter as tk
from tkinter import ttk

import customtkinter as ctk

from app.core.report import nmap_style_output
from app.ui import theme as T
from app.ui.icons import LABELS, device_icon

RISK_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def export_pdf(app, button: ctk.CTkButton) -> None:
    """Ask where to save, build the PDF off the UI thread, then offer to open it."""
    import os
    import threading
    from tkinter import filedialog, messagebox

    from app.ui.pdf_report import build_pdf, default_filename
    from app.ui.screen_details import CATEGORY_LABEL

    s = app.session
    path = filedialog.asksaveasfilename(
        parent=app, title="Salva report PDF", defaultextension=".pdf",
        initialfile=default_filename(s.target), filetypes=[("Documento PDF", "*.pdf")],
        initialdir=os.path.join(os.path.expanduser("~"), "Downloads"))
    if not path:
        return
    label = button.cget("text")
    button.configure(text="Creazione PDF…", state="disabled")
    try:
        text = nmap_style_output(s.result, s.host, s.port_infos, app.portdb, s.guess)
    except Exception:
        text = ""

    def work():
        try:
            build_pdf(path, s, app.portdb, text, CATEGORY_LABEL)
            app.after(0, done, None)
        except Exception as exc:
            app.after(0, done, exc)

    def done(err):
        if button.winfo_exists():
            button.configure(text=label, state="normal")
        if err is not None:
            messagebox.showerror("Report non creato", f"Impossibile salvare il PDF:\n{err}", parent=app)
        elif messagebox.askyesno("Report salvato", f"Report salvato in:\n{path}\n\nVuoi aprirlo ora?", parent=app):
            os.startfile(path)

    threading.Thread(target=work, daemon=True).start()


def style_treeview(root) -> str:
    st = ttk.Style(root)
    st.theme_use("clam")
    st.configure("NP.Treeview", background=T.PANEL, fieldbackground=T.PANEL, foreground=T.TEXT,
                 bordercolor=T.LINE, borderwidth=0, rowheight=34, font=(T.BODY, 11))
    st.configure("NP.Treeview.Heading", background=T.RAISED, foreground=T.MUTED, relief="flat",
                 font=(T.BODY, 10, "bold"), borderwidth=0, padding=(8, 8))
    st.map("NP.Treeview.Heading", background=[("active", T.LINE)])
    st.map("NP.Treeview", background=[("selected", "#2B3A2A")], foreground=[("selected", T.TEXT)])
    st.layout("NP.Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
    return "NP.Treeview"


class ResultsScreen(ctk.CTkFrame):
    def __init__(self, master, app) -> None:
        super().__init__(master, fg_color=T.INK, corner_radius=0)
        self.app = app
        s = app.session
        self.ports = sorted(s.result.open_ports)

        self._summary(s)

        self.tabs = ctk.CTkTabview(self, fg_color=T.PANEL, corner_radius=T.R_PANEL,
                                   border_width=1, border_color=T.LINE,
                                   segmented_button_fg_color=T.INK,
                                   segmented_button_selected_color=T.RAISED,
                                   segmented_button_selected_hover_color=T.LINE,
                                   segmented_button_unselected_color=T.INK,
                                   segmented_button_unselected_hover_color=T.PANEL,
                                   text_color=T.TEXT, anchor="w")
        self.tabs.pack(fill="both", expand=True, padx=T.PAD, pady=(8, T.PAD))
        self.tabs._segmented_button.configure(font=T.font(13, "bold"), height=34)
        for name in ("Porte e servizi", "Mappa porte", "Output", "Dettagli host"):
            self.tabs.add(name)
        self._ports_tab(self.tabs.tab("Porte e servizi"))
        self._map_tab(self.tabs.tab("Mappa porte"))
        self._output_tab(self.tabs.tab("Output"))
        self._host_tab(self.tabs.tab("Dettagli host"))

    # ── summary strip ────────────────────────────────────────────────────
    def _summary(self, s) -> None:
        strip = ctk.CTkFrame(self, fg_color="transparent")
        strip.pack(fill="x", padx=T.PAD, pady=(24, 8))
        g = s.guess
        kind = getattr(g, "device_type", "unknown")
        ctk.CTkLabel(strip, text="", image=device_icon(kind, 72)).pack(side="left", padx=(0, 18))

        mid = ctk.CTkFrame(strip, fg_color="transparent")
        mid.pack(side="left", fill="x", expand=True)
        ctk.CTkLabel(mid, text=s.target, font=T.mono(30, "bold"), text_color=T.TEXT, anchor="w"
                     ).pack(fill="x")
        host = s.host
        name = getattr(host, "hostname", None)
        label = getattr(g, "label", None) or LABELS.get(kind, "Dispositivo")
        conf = getattr(g, "confidence", 0)
        sub = f"{label}  ·  affidabilità {conf}%"
        if name:
            sub = f"{name}   ·   {sub}"
        ctk.CTkLabel(mid, text=sub, font=T.body(), text_color=T.MUTED, anchor="w").pack(fill="x")

        facts = ctk.CTkFrame(mid, fg_color="transparent")
        facts.pack(fill="x", pady=(10, 0))
        lat = getattr(host, "latency_ms", None)
        mac = getattr(host, "mac", None)
        vendor = getattr(host, "vendor", None)
        items = [
            (str(len(self.ports)), "porte aperte", T.PHOSPHOR),
            (f"{s.result.duration:.1f} s", "durata", T.TEXT),
            (("< 1 ms" if lat < 1 else f"{lat:.0f} ms") if lat is not None else "n/d", "latenza", T.TEXT),
            (vendor or (mac or "n/d"), "produttore" if vendor else "indirizzo MAC", T.TEXT),
        ]
        for value, cap, colour in items:
            cell = ctk.CTkFrame(facts, fg_color="transparent")
            cell.pack(side="left", padx=(0, 32))
            ctk.CTkLabel(cell, text=value, font=T.mono(16, "bold"), text_color=colour).pack(anchor="w")
            ctk.CTkLabel(cell, text=cap, font=T.small(), text_color=T.FAINT).pack(anchor="w")

        cta = ctk.CTkFrame(strip, fg_color="transparent")
        cta.pack(side="right", anchor="center")
        btn = T.primary_button(cta, f"Apri dettagli porte  ({len(self.ports)})",
                               lambda: self.app.show("details"), width=270, height=60)
        btn.configure(font=T.font(16, "bold"))
        btn.pack()
        if not self.ports:
            btn.configure(text="Apri analisi dispositivo")
        ctk.CTkLabel(cta, text="Servizi, rischi e consigli per ogni porta", font=T.small(),
                     text_color=T.FAINT).pack(pady=(6, 8))
        pdf_btn = T.ghost_button(cta, "Scarica report PDF", None, width=270, height=38)
        pdf_btn.configure(command=lambda: export_pdf(self.app, pdf_btn))
        pdf_btn.pack()

    # ── tab: ports table ─────────────────────────────────────────────────
    def _ports_tab(self, tab) -> None:
        if not self.ports:
            self._empty(tab, "Nessuna porta TCP aperta",
                        "Il dispositivo non accetta connessioni su nessuna delle 65.535 porte: "
                        "è protetto da un firewall, è spento oppure filtra le richieste di questa rete.")
            return
        frame = tk.Frame(tab, bg=T.PANEL)
        frame.pack(fill="both", expand=True, padx=4, pady=4)
        cols = ("port", "state", "service", "version", "category", "risk")
        tree = ttk.Treeview(frame, columns=cols, show="headings", style=style_treeview(self))
        heads = {"port": ("Porta", 110), "state": ("Stato", 80), "service": ("Servizio", 170),
                 "version": ("Versione / banner", 330), "category": ("Categoria", 150),
                 "risk": ("Rischio", 100)}
        for c in cols:
            tree.heading(c, text=heads[c][0], anchor="w")
            tree.column(c, width=heads[c][1], anchor="w", stretch=c == "version")
        for lvl, colour in T.RISK.items():
            tree.tag_configure(lvl, foreground=T.TEXT)
            tree.tag_configure(f"r_{lvl}", foreground=colour)
        from app.ui.screen_details import CATEGORY_LABEL
        infos = self.app.session.port_infos
        for p in self.ports:
            e = self.app.portdb.lookup(p)
            info = infos.get(p)
            ver = ""
            if info is not None:
                ver = info.product_guess or info.http_server or (info.banner or "")
            risk = e.get("risk", "medium")
            tree.insert("", "end", iid=str(p), tags=(f"r_{risk}",), values=(
                f"{p}/tcp", "aperta", e.get("service", "unknown"), ver[:80],
                CATEGORY_LABEL.get(e.get("category"), e.get("category", "Altro")),
                T.RISK_LABEL.get(risk, risk)))
        sb = ctk.CTkScrollbar(frame, command=tree.yview, button_color=T.LINE)
        tree.configure(yscrollcommand=sb.set)
        tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        def open_port(_e=None):
            sel = tree.selection()
            if sel:
                self.app.session.focus_port = int(sel[0])
                self.app.show("details")
        tree.bind("<Double-1>", open_port)
        tree.bind("<Return>", open_port)
        ctk.CTkLabel(tab, text="Doppio clic su una porta per aprirne la scheda completa.",
                     font=T.small(), text_color=T.FAINT, anchor="w").pack(fill="x", padx=6, pady=(4, 0))

    # ── tab: port map (65,535 ports as a lit patch panel) ────────────────
    def _map_tab(self, tab) -> None:
        cols, rows = 64, 16           # 1024 cells × 64 ports = 65,536
        per = 64
        canvas = tk.Canvas(tab, bg=T.PANEL, highlightthickness=0, height=330)
        canvas.pack(fill="both", expand=True, padx=8, pady=8)
        tip = ctk.CTkLabel(tab, text="Passa il mouse su una cella per vedere l'intervallo di porte.",
                           font=T.small(), text_color=T.MUTED, anchor="w")
        tip.pack(fill="x", padx=8, pady=(0, 6))
        cells: dict[int, list[int]] = {}
        for p in self.ports:
            cells.setdefault(p // per, []).append(p)

        def draw(_e=None):
            canvas.delete("all")
            w = canvas.winfo_width() - 60
            h = canvas.winfo_height() - 30
            if w < 100 or h < 60:
                return
            cw, ch = w / cols, h / rows
            for r in range(rows):
                canvas.create_text(52, 10 + r * ch + ch / 2, text=f"{r * cols * per:>5}",
                                   fill=T.FAINT, font=(T.MONO, 8), anchor="e")
                for c in range(cols):
                    idx = r * cols + c
                    x0, y0 = 58 + c * cw, 10 + r * ch
                    hit = cells.get(idx)
                    if hit:
                        worst = min((RISK_ORDER.get(self.app.portdb.lookup(p).get("risk"), 2) for p in hit))
                        colour = [T.RISK["critical"], T.RISK["high"], T.AMBER, T.PHOSPHOR][worst]
                    else:
                        colour = T.RAISED
                    canvas.create_rectangle(x0 + 1, y0 + 1, x0 + cw - 2, y0 + ch - 2, fill=colour,
                                            outline="", tags=(f"c{idx}",))
            canvas._geom = (cw, ch)

        def hover(e):
            g = getattr(canvas, "_geom", None)
            if not g:
                return
            c, r = int((e.x - 58) // g[0]), int((e.y - 10) // g[1])
            if 0 <= c < cols and 0 <= r < rows:
                idx = r * cols + c
                lo, hi = max(1, idx * per), min(65535, idx * per + per - 1)
                hit = cells.get(idx)
                if hit:
                    txt = f"Porte {lo}–{hi}:  aperte " + ", ".join(
                        f"{p} ({self.app.portdb.lookup(p).get('service', '?')})" for p in hit)
                else:
                    txt = f"Porte {lo}–{hi}:  tutte chiuse o filtrate"
                tip.configure(text=txt, text_color=T.TEXT if hit else T.MUTED)

        def click(e):
            g = getattr(canvas, "_geom", None)
            if not g:
                return
            idx = int((e.y - 10) // g[1]) * cols + int((e.x - 58) // g[0])
            if cells.get(idx):
                self.app.session.focus_port = cells[idx][0]
                self.app.show("details")

        canvas.bind("<Configure>", draw)
        canvas.bind("<Motion>", hover)
        canvas.bind("<Button-1>", click)

        legend = ctk.CTkFrame(tab, fg_color="transparent")
        legend.pack(fill="x", padx=8, pady=(0, 8))
        for text, colour in (("Rischio basso", T.PHOSPHOR), ("Medio", T.AMBER), ("Alto", T.RISK["high"]),
                             ("Critico", T.RISK["critical"]), ("Chiuse o filtrate", T.RAISED)):
            ctk.CTkLabel(legend, text="", width=14, height=14, corner_radius=3, fg_color=colour
                         ).pack(side="left", padx=(0, 6))
            ctk.CTkLabel(legend, text=text, font=T.small(), text_color=T.MUTED).pack(side="left", padx=(0, 18))

    # ── tab: raw output ──────────────────────────────────────────────────
    def _output_tab(self, tab) -> None:
        s = self.app.session
        try:
            text = nmap_style_output(s.result, s.host, s.port_infos, self.app.portdb, s.guess)
        except Exception as exc:
            text = f"Impossibile generare l'output: {exc}"
        box = ctk.CTkTextbox(tab, fg_color=T.INK, text_color="#C9F7DA", font=T.mono(13),
                             corner_radius=T.R_CONTROL, wrap="none", border_width=1, border_color=T.LINE)
        box.pack(fill="both", expand=True, padx=4, pady=4)
        box.insert("end", text)
        box.configure(state="disabled")

        def copy():
            self.clipboard_clear()
            self.clipboard_append(text)
            btn.configure(text="Output copiato")
            self.after(1600, lambda: btn.winfo_exists() and btn.configure(text="Copia output"))
        btn = T.ghost_button(tab, "Copia output", copy, width=140, height=34)
        btn.pack(anchor="e", padx=4, pady=(4, 0))

    # ── tab: host details ────────────────────────────────────────────────
    def _host_tab(self, tab) -> None:
        s = self.app.session
        h, g, r = s.host, s.guess, s.result
        rows = [
            ("Indirizzo IP", s.target),
            ("Nome host (DNS inverso)", getattr(h, "hostname", None) or "non risolto"),
            ("Indirizzo MAC", getattr(h, "mac", None) or "non disponibile (host fuori dalla rete locale o non in cache ARP)"),
            ("Produttore scheda", getattr(h, "vendor", None) or "sconosciuto"),
            ("TTL risposta ping", str(getattr(h, "ttl", None) or "nessuna risposta al ping")),
            ("Famiglia OS dal TTL", getattr(h, "os_family_ttl", None) or "n/d"),
            ("Latenza", f"{h.latency_ms:.1f} ms" if getattr(h, "latency_ms", None) is not None else "n/d"),
            ("Dispositivo stimato", f"{getattr(g, 'label', '?')} ({getattr(g, 'confidence', 0)}%)"),
            ("Sistema operativo stimato", getattr(g, "os_guess", None) or "n/d"),
            ("Scheda usata", f"{s.adapter.name}  ({r.source_ip or 'automatica'})" if s.adapter else "n/d"),
            ("Porte controllate", f"{r.total_scanned:,}".replace(",", ".")),
            ("Inizio / fine", f"{r.started:%d/%m/%Y %H:%M:%S}  →  {r.finished:%H:%M:%S}"),
        ]
        grid = ctk.CTkScrollableFrame(tab, fg_color="transparent")
        grid.pack(fill="both", expand=True, padx=4, pady=4)
        grid.grid_columnconfigure(1, weight=1)
        for i, (k, v) in enumerate(rows):
            ctk.CTkLabel(grid, text=k, font=T.body(), text_color=T.MUTED, anchor="w"
                         ).grid(row=i, column=0, sticky="w", padx=(8, 24), pady=7)
            ctk.CTkLabel(grid, text=v, font=T.mono(14), text_color=T.TEXT, anchor="w", justify="left",
                         wraplength=640).grid(row=i, column=1, sticky="w", pady=7)

    def _empty(self, tab, title: str, text: str) -> None:
        box = ctk.CTkFrame(tab, fg_color="transparent")
        box.pack(expand=True)
        ctk.CTkLabel(box, text=title, font=T.h2(), text_color=T.TEXT).pack()
        ctk.CTkLabel(box, text=text, font=T.body(), text_color=T.MUTED, wraplength=560).pack(pady=(8, 16))
        T.ghost_button(box, "Prova un altro indirizzo", lambda: self.app.show("target"), width=220).pack()
