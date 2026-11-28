"""Generate the README screenshots with fictional demo data (no real network is scanned).

    python tools/demo_screenshots.py

Writes PNG/GIF files to docs/images/. The demo host is an imaginary Synology NAS.
"""
from __future__ import annotations

import os
import sys
import threading
import time
from datetime import datetime, timedelta

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "docs", "images")
sys.path.insert(0, ROOT)
os.chdir(ROOT)
os.makedirs(OUT, exist_ok=True)

from PIL import Image, ImageGrab  # noqa: E402

from app.core.adapters import Adapter  # noqa: E402
from app.core.fingerprint import HostInfo, PortInfo  # noqa: E402
from app.core.scanner import ScanProgress, ScanResult  # noqa: E402

TARGET = "192.168.1.50"
OPEN = [22, 80, 139, 443, 445, 548, 873, 5000, 5001, 6690]

ADAPTERS = [
    Adapter("Ethernet", "192.168.1.20", "255.255.255.0", "192.168.1.0/24", "02:5E:10:4A:7C:01", True, 1000, "ethernet"),
    Adapter("Wi-Fi", "192.168.1.36", "255.255.255.0", "192.168.1.0/24", "02:5E:10:4A:7C:02", True, 866, "wifi"),
    Adapter("vEthernet (WSL)", "172.24.80.1", "255.255.240.0", "172.24.80.0/20", "02:15:5D:00:00:10", True, 10000, "virtual"),
    Adapter("VPN aziendale", "10.8.0.6", "255.255.255.0", "10.8.0.0/24", None, False, 0, "virtual"),
    Adapter("Loopback Pseudo-Interface 1", "127.0.0.1", "255.0.0.0", "127.0.0.0/8", None, True, 1073, "loopback"),
]

INFOS = {
    22: PortInfo(22, "SSH-2.0-OpenSSH_8.2", None, None, None, None, "OpenSSH 8.2"),
    80: PortInfo(80, None, "nginx", "Synology DiskStation", None, None, "nginx"),
    443: PortInfo(443, None, "nginx", "Synology DiskStation", "CN=synology.local", "CN=Synology Inc. CA", "nginx"),
    5000: PortInfo(5000, None, "nginx", "Synology DiskStation - DS920+", None, None, "Synology DSM"),
    5001: PortInfo(5001, None, "nginx", "Synology DiskStation - DS920+", "CN=diskstation.local",
                   "CN=Synology Inc. CA", "Synology DSM"),
    873: PortInfo(873, "@RSYNCD: 31.0", None, None, None, None, "rsync 31"),
}
HOST = HostInfo(TARGET, "diskstation.local", "00:11:32:AB:CD:EF", "Synology", "nas", 64, 0.6,
                "Linux/Unix/macOS/Android")


class FakeScanner:
    """Replays a plausible 65,535-port scan in a few seconds."""

    def __init__(self, target, source_ip, *a, **k):
        self.target, self.source_ip = target, source_ip
        self.result = None
        self._stop = False

    def start(self, cb):
        def run():
            t0 = time.time()
            total, steps = 65535, 70
            for i in range(1, steps + 1):
                if self._stop:
                    return
                scanned = int(total * i / steps)
                found = [p for p in OPEN if p <= scanned * 0.12 or i == steps]
                cb(ScanProgress(scanned, total, found, scanned / (time.time() - t0 + 0.01) / 3.2,
                                (time.time() - t0) * 3.2, False))
                time.sleep(0.11)
            now = datetime.now()
            self.result = ScanResult(TARGET, self.source_ip, list(OPEN), now - timedelta(seconds=18.4), now,
                                     18.4, total, 0.35, 812, 64713, False, None, [])
            cb(ScanProgress(total, total, list(OPEN), 3560.0, 18.4, True))
        threading.Thread(target=run, daemon=True).start()

    def cancel(self):
        self._stop = True


import app.ui.matrix_loader as ml  # noqa: E402
import app.ui.screen_adapter as sa  # noqa: E402
import app.ui.screen_target as st  # noqa: E402

sa.list_adapters = lambda: list(ADAPTERS)
st.default_gateway = lambda: "192.168.1.1"
ml.default_gateway = lambda: "192.168.1.1"
ml.PortScanner = FakeScanner
ml.fingerprint_ports = lambda ip, ports, source_ip=None, timeout=2.0: {p: INFOS[p] for p in ports if p in INFOS}
ml.probe_host = lambda ip, oui: HOST

from app.main import App  # noqa: E402

app = App()
app.after(120, lambda: (app.state("normal"), app.geometry("1260x650+10+0")))
frames: list[Image.Image] = []


def grab(name: str | None = None) -> Image.Image:
    app.update()
    x, y = app.winfo_rootx(), app.winfo_rooty()
    img = ImageGrab.grab((x, y, x + app.winfo_width(), y + app.winfo_height()), all_screens=True)
    if name:
        img.save(os.path.join(OUT, name + ".png"), optimize=True)
        print("saved", name, flush=True)
    return img


def s1():
    grab("01-scheda-di-rete")
    app.screen._continue()
    app.after(600, s2)


def s2():
    app.screen.var.set(TARGET)
    app.update()
    grab("02-indirizzo-ip")
    app.screen._start()
    app.after(700, gif_frame)


def gif_frame():
    if type(app.screen).__name__ == "ScanScreen":
        frames.append(grab().convert("RGB").resize((960, 570), Image.LANCZOS))
        if len(frames) == 22:
            frames[-1].save(os.path.join(OUT, "03-scansione.png"), optimize=True)
        app.after(110, gif_frame)
    else:
        save_gif()
        app.after(700, results)


def save_gif():
    pal = [f.quantize(colors=96, method=Image.Quantize.MEDIANCUT) for f in frames]
    pal[0].save(os.path.join(OUT, "scansione-matrix.gif"), save_all=True, append_images=pal[1:],
                duration=110, loop=0, optimize=True)
    print("saved gif", len(frames), flush=True)


def results():
    grab("04-risultati-porte")
    for name, tab in (("05-mappa-porte", "Mappa porte"), ("06-output", "Output"),
                      ("07-dettagli-host", "Dettagli host")):
        app.screen.tabs.set(tab)
        app.update()
        time.sleep(0.25)
        grab(name)
    app.session.focus_port = 5001
    app.show("details")
    app.after(700, details)


def details():
    grab("08-dettagli-porta")
    app.screen._select(445)
    app.after(400, lambda: (grab("09-dettagli-porta-smb"), pdf()))


def pdf():
    from app.core.report import nmap_style_output
    from app.ui.pdf_report import build_pdf
    from app.ui.screen_details import CATEGORY_LABEL
    s = app.session
    path = os.path.join(OUT, "_demo.pdf")
    build_pdf(path, s, app.portdb, nmap_style_output(s.result, s.host, s.port_infos, app.portdb, s.guess),
              CATEGORY_LABEL)
    try:
        import pymupdf
        doc = pymupdf.open(path)
        pages = [Image.frombytes("RGB", (p.width, p.height), p.samples)
                 for p in (doc[i].get_pixmap(dpi=80) for i in (0, 2, 3))]
        doc.close()
        w = sum(p.width for p in pages) + 40 * (len(pages) + 1)
        h = max(p.height for p in pages) + 80
        sheet = Image.new("RGB", (w, h), "#0E1621")
        x = 40
        for p in pages:
            sheet.paste(p, (x, 40))
            x += p.width + 40
        sheet.save(os.path.join(OUT, "10-report-pdf.png"), optimize=True)
        print("saved pdf preview", flush=True)
    except ImportError:
        print("pymupdf not installed: PDF preview skipped", flush=True)
    os.replace(path, os.path.join(ROOT, "docs", "esempio-report.pdf"))
    app.after(200, app.destroy)


app.after(900, s1)
app.mainloop()
