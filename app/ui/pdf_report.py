"""PDF report: every scan fact, including the full per-port deep dive."""
from __future__ import annotations

import os
from datetime import datetime

from fpdf import FPDF
from fpdf.enums import XPos, YPos
from fpdf.fonts import FontFace

from app.ui.icons import LABELS, _pil

import logging

logging.getLogger("fontTools").setLevel(logging.ERROR)

FONT_DIR =os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Fonts")
INK = (14, 22, 33)
MUTED = (96, 110, 128)
LINE = (214, 221, 230)
AMBER = (201, 133, 10)
SOFT = (245, 247, 250)
RISK = {"low": (31, 150, 84), "medium": (201, 133, 10), "high": (222, 98, 38), "critical": (205, 35, 70)}
RISK_LABEL = {"low": "Basso", "medium": "Medio", "high": "Alto", "critical": "Critico"}

NL = dict(new_x=XPos.LMARGIN, new_y=YPos.NEXT)


class Report(FPDF):
    def __init__(self, target: str) -> None:
        super().__init__(format="A4")
        self.target = target
        self.set_margins(18, 18, 18)
        self.set_auto_page_break(True, 18)
        self.sans, self.mono = self._fonts()

    def _fonts(self) -> tuple[str, str]:
        try:
            self.add_font("Sans", "", os.path.join(FONT_DIR, "segoeui.ttf"))
            self.add_font("Sans", "B", os.path.join(FONT_DIR, "segoeuib.ttf"))
            self.add_font("Sans", "I", os.path.join(FONT_DIR, "segoeuii.ttf"))
            self.add_font("Mono", "", os.path.join(FONT_DIR, "consola.ttf"))
            self.add_font("Mono", "B", os.path.join(FONT_DIR, "consolab.ttf"))
            return "Sans", "Mono"
        except Exception:
            return "Helvetica", "Courier"

    def header(self) -> None:
        if self.page_no() == 1:
            return
        self.set_font(self.sans, "", 8)
        self.set_text_color(*MUTED)
        self.cell(0, 6, f"NetProbe  ·  report di scansione {self.target}", **NL)
        self.set_draw_color(*LINE)
        self.line(self.l_margin, self.get_y(), self.w - self.r_margin, self.get_y())
        self.ln(4)

    def footer(self) -> None:
        self.set_y(-12)
        self.set_font(self.sans, "", 8)
        self.set_text_color(*MUTED)
        self.cell(0, 6, f"Pagina {self.page_no()} di {{nb}}", align="R")

    # ── helpers ──────────────────────────────────────────────────────────
    def t(self, s: str) -> str:
        s = "" if s is None else str(s)
        if self.sans == "Helvetica":
            return s.encode("latin-1", "replace").decode("latin-1")
        return s

    def h1(self, s: str) -> None:
        self.set_font(self.sans, "B", 18)
        self.set_text_color(*INK)
        self.multi_cell(0, 9, self.t(s), **NL)
        self.set_draw_color(*AMBER)
        self.set_line_width(0.8)
        self.line(self.l_margin, self.get_y() + 1, self.l_margin + 24, self.get_y() + 1)
        self.set_line_width(0.2)
        self.ln(5)

    def h2(self, s: str, colour=INK) -> None:
        self.need(16)  # never leave a heading alone at the bottom of a page
        self.set_font(self.sans, "B", 11)
        self.set_text_color(*colour)
        self.multi_cell(0, 6, self.t(s), **NL)

    def para(self, s: str, size: int = 10, colour=INK, mono: bool = False) -> None:
        if not s:
            return
        self.set_font(self.mono if mono else self.sans, "", size)
        self.set_text_color(*colour)
        self.multi_cell(0, 5 if size <= 10 else 6, self.t(s), **NL)
        self.ln(1.5)

    def kv(self, rows: list[tuple[str, str]], key_w: float = 52) -> None:
        for k, v in rows:
            y = self.get_y()
            self.set_font(self.sans, "", 9.5)
            self.set_text_color(*MUTED)
            self.multi_cell(key_w, 5.5, self.t(k), new_x=XPos.RIGHT, new_y=YPos.TOP)
            self.set_font(self.mono, "", 9.5)
            self.set_text_color(*INK)
            self.multi_cell(0, 5.5, self.t(v or "n/d"), **NL)
            self.set_y(max(self.get_y(), y + 5.5) + 0.8)

    def badge(self, s: str, colour) -> None:
        self.set_font(self.sans, "B", 8.5)
        self.set_fill_color(*colour)
        self.set_text_color(255, 255, 255)
        w = self.get_string_width(self.t(s)) + 6
        self.cell(w, 6, self.t(s), fill=True, new_x=XPos.RIGHT, new_y=YPos.TOP)
        self.cell(2, 6, "")

    def need(self, height: float) -> None:
        if self.get_y() + height > self.h - self.b_margin:
            self.add_page()


def build_pdf(path: str, session, portdb, nmap_text: str, category_label: dict) -> str:
    s = session
    r, h, g = s.result, s.host, s.guess
    ports = sorted(r.open_ports)
    pdf = Report(s.target)
    pdf.alias_nb_pages()
    pdf.set_title(f"NetProbe - {s.target}")
    pdf.set_author("NetProbe")
    pdf.add_page()

    # ── cover ─────────────────────────────────────────────────────────────
    pdf.set_fill_color(*INK)
    pdf.rect(0, 0, pdf.w, 64, "F")
    kind = getattr(g, "device_type", "unknown")
    pdf.image(_pil(kind, "#F2B33D"), x=pdf.w - 18 - 40, y=12, w=40, h=40)
    pdf.set_xy(18, 16)
    pdf.set_font(pdf.sans, "", 10)
    pdf.set_text_color(242, 179, 61)
    pdf.cell(0, 6, "NetProbe  ·  report di scansione porte", **NL)
    pdf.set_font(pdf.mono, "B", 28)
    pdf.set_text_color(255, 255, 255)
    pdf.cell(0, 14, s.target, **NL)
    pdf.set_font(pdf.sans, "", 11)
    pdf.set_text_color(200, 210, 222)
    label = getattr(g, "label", None) or LABELS.get(kind, "Dispositivo")
    pdf.cell(0, 6, pdf.t(f"{label}  ·  affidabilità {getattr(g, 'confidence', 0)}%"), **NL)
    pdf.cell(0, 6, pdf.t(f"Generato il {datetime.now():%d/%m/%Y alle %H:%M}"), **NL)
    pdf.set_y(74)

    # summary tiles
    tiles = [(str(len(ports)), "porte aperte"), (f"{r.total_scanned:,}".replace(",", "."), "porte controllate"),
             (f"{r.duration:.1f} s", "durata"),
             (("< 1 ms" if h.latency_ms < 1 else f"{h.latency_ms:.0f} ms")
              if getattr(h, "latency_ms", None) is not None else "n/d", "latenza")]
    tw = (pdf.w - 36 - 9) / 4
    for i, (v, c) in enumerate(tiles):
        x = 18 + i * (tw + 3)
        pdf.set_fill_color(*SOFT)
        pdf.rect(x, 74, tw, 22, "F")
        pdf.set_xy(x + 4, 77)
        pdf.set_font(pdf.mono, "B", 15)
        pdf.set_text_color(*INK)
        pdf.cell(tw - 8, 8, v)
        pdf.set_xy(x + 4, 86)
        pdf.set_font(pdf.sans, "", 8.5)
        pdf.set_text_color(*MUTED)
        pdf.cell(tw - 8, 5, c)
    pdf.set_y(104)

    # risk overview
    counts = {k: 0 for k in RISK}
    for p in ports:
        counts[portdb.lookup(p).get("risk", "medium")] = counts.get(portdb.lookup(p).get("risk", "medium"), 0) + 1
    pdf.h2("Esposizione per livello di rischio")
    pdf.ln(1)
    for lvl in ("critical", "high", "medium", "low"):
        pdf.badge(f"{RISK_LABEL[lvl]}: {counts.get(lvl, 0)}", RISK[lvl])
    pdf.ln(10)

    # ── host ──────────────────────────────────────────────────────────────
    pdf.h1("Dispositivo analizzato")
    pdf.kv([
        ("Indirizzo IP", s.target),
        ("Nome host (DNS inverso)", getattr(h, "hostname", None) or "non risolto"),
        ("Indirizzo MAC", getattr(h, "mac", None) or "non disponibile"),
        ("Produttore scheda", getattr(h, "vendor", None) or "sconosciuto"),
        ("TTL risposta ping", str(getattr(h, "ttl", None) or "nessuna risposta")),
        ("Famiglia OS dal TTL", getattr(h, "os_family_ttl", None) or "n/d"),
        ("Scheda di rete usata", f"{s.adapter.name} ({r.source_ip or 'automatica'})" if s.adapter else "n/d"),
        ("Inizio scansione", f"{r.started:%d/%m/%Y %H:%M:%S}"),
        ("Fine scansione", f"{r.finished:%d/%m/%Y %H:%M:%S}"),
    ])
    pdf.ln(4)
    pdf.h1("Stima del tipo di dispositivo")
    pdf.kv([("Tipo stimato", label), ("Sistema operativo", getattr(g, "os_guess", None) or "n/d"),
            ("Affidabilità", f"{getattr(g, 'confidence', 0)}%")])
    reasons = getattr(g, "reasons", []) or []
    if reasons:
        pdf.h2("Indizi usati")
        pdf.para("\n".join(f"•  {x}" for x in reasons), 9.5)
    alts = [a for a in (getattr(g, "alternatives", []) or []) if a[0] != kind]
    if alts:
        pdf.h2("Ipotesi alternative")
        pdf.para(", ".join(f"{LABELS.get(a, a)} ({p}%)" for a, p in alts), 9.5)

    # ── ports table ───────────────────────────────────────────────────────
    pdf.add_page()
    pdf.h1(f"Porte aperte ({len(ports)})")
    if not ports:
        pdf.para("Nessuna delle 65.535 porte TCP ha accettato connessioni: il dispositivo è protetto da un "
                 "firewall, è spento oppure filtra le richieste provenienti da questa rete.")
    else:
        pdf.set_font(pdf.sans, "", 9)
        pdf.set_fill_color(255, 255, 255)
        pdf.set_draw_color(*LINE)
        pdf.set_text_color(*INK)
        with pdf.table(col_widths=(16, 30, 58, 34, 18), line_height=5.5, text_align="LEFT",
                       headings_style=FontFace(emphasis="BOLD", color=MUTED, fill_color=SOFT),
                       borders_layout="HORIZONTAL_LINES",
                       first_row_as_headings=True) as table:
            hdr = table.row()
            for t in ("Porta", "Servizio", "Versione / banner", "Categoria", "Rischio"):
                hdr.cell(pdf.t(t))
            for p in ports:
                e = portdb.lookup(p)
                info = s.port_infos.get(p)
                ver = ""
                if info is not None:
                    ver = info.product_guess or info.http_server or (info.banner or "")
                row = table.row()
                row.cell(f"{p}/tcp")
                row.cell(pdf.t(e.get("service", "unknown")))
                row.cell(pdf.t(ver[:90]))
                row.cell(pdf.t(category_label.get(e.get("category"), e.get("category", ""))))
                row.cell(pdf.t(RISK_LABEL.get(e.get("risk"), e.get("risk", ""))))

    # ── per-port deep dive ────────────────────────────────────────────────
    for p in ports:
        e = portdb.lookup(p)
        info = s.port_infos.get(p)
        risk = e.get("risk", "medium")
        pdf.add_page()
        pdf.set_font(pdf.mono, "B", 30)
        pdf.set_text_color(*RISK.get(risk, AMBER))
        pdf.cell(0, 14, f"{p}/{e.get('protocol', 'tcp')}", **NL)
        pdf.set_font(pdf.sans, "B", 16)
        pdf.set_text_color(*INK)
        pdf.multi_cell(0, 8, pdf.t(e.get("name") or e.get("service", "")), **NL)
        pdf.ln(1)
        pdf.badge("Aperta", RISK["low"])
        pdf.badge(f"Rischio {RISK_LABEL.get(risk, risk).lower()}", RISK.get(risk, AMBER))
        pdf.badge(category_label.get(e.get("category"), e.get("category", "")), MUTED)
        pdf.ln(10)
        pdf.para(f"Servizio: {e.get('service', 'unknown')}", 9, MUTED, mono=True)

        hint = portdb.malware_hint(p) if hasattr(portdb, "malware_hint") else None
        if hint:
            pdf.h2(f"Attenzione: porta usata anche da malware ({hint.get('name', '')})", RISK["critical"])
            pdf.para(hint.get("description", ""), 9.5)
        _section(pdf, "Cos'è", e.get("description"))
        if info is not None:
            facts = [(k, v) for k, v in (("Prodotto rilevato", info.product_guess), ("Server HTTP", info.http_server),
                                         ("Titolo pagina", info.http_title), ("Certificato TLS", info.tls_subject),
                                         ("Emesso da", info.tls_issuer), ("Banner", info.banner)) if v]
            if facts:
                pdf.need(20)
                pdf.h2("Rilevato su questo dispositivo", AMBER)
                pdf.kv(facts, 40)
                pdf.ln(2)
        _section(pdf, "Software tipici", ", ".join(e.get("common_software") or []))
        _section(pdf, "Dispositivi che la usano", ", ".join(LABELS.get(x, x) for x in e.get("typical_devices") or []))
        _section(pdf, "Sicurezza, vulnerabilità note e storia", e.get("notes"))
        recs = e.get("recommendations") or []
        if recs:
            _section(pdf, "Cosa fare", "\n".join(f"{i}.  {x}" for i, x in enumerate(recs, 1)))
        if e.get("references"):
            _section(pdf, "Riferimenti", ", ".join(e["references"]))
        _section(pdf, "Verifica sul PC che offre il servizio", f"netstat -ano | findstr :{p}", mono=True)

    # ── appendix ──────────────────────────────────────────────────────────
    pdf.add_page()
    pdf.h1("Appendice: output completo")
    pdf.para(nmap_text, 8, INK, mono=True)
    pdf.ln(4)
    pdf.para("Report generato da NetProbe con scansione TCP connect. Le stime di dispositivo e sistema operativo "
             "sono euristiche; descrizioni e note di sicurezza provengono dal database interno e vanno verificate "
             "con le fonti ufficiali del produttore prima di interventi critici.", 8, MUTED)

    pdf.output(path)
    return path


def _section(pdf: Report, title: str, body: str | None, mono: bool = False) -> None:
    if not body:
        return
    pdf.need(18)
    pdf.ln(1)
    pdf.h2(title, AMBER)
    pdf.para(body, 9 if mono else 10, mono=mono)


def default_filename(target: str) -> str:
    return f"NetProbe_{target.replace('.', '-')}_{datetime.now():%Y%m%d_%H%M}.pdf"
