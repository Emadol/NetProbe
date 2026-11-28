"""NetProbe — entry point and screen router."""
from __future__ import annotations

import ctypes
import os
import sys
from dataclasses import dataclass, field

# Allow `python app/main.py` as well as `python -m app.main` and the frozen exe.
if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import customtkinter as ctk
from PIL import ImageTk

from app.core.paths import resource_path
from app.core.portdb import PortDB
from app.ui import theme as T
from app.ui.icons import app_icon_image

STEPS = ("Scheda di rete", "Indirizzo IP", "Scansione", "Risultati")


@dataclass
class Session:
    """Everything one scan produces; reset by 'Nuova scansione'."""
    adapter: object | None = None
    target: str = ""
    result: object | None = None
    host: object | None = None
    port_infos: dict = field(default_factory=dict)
    guess: object | None = None
    gateway: str | None = None
    focus_port: int | None = None


class App(ctk.CTk):
    def __init__(self) -> None:
        super().__init__()
        T.setup()
        self.title("NetProbe — scanner porte di rete")
        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        w, h = min(1200, sw - 60), min(800, sh - 90)
        self.geometry(f"{w}x{h}+{max(0, (sw - w) // 2)}+{max(0, (sh - h) // 2 - 20)}")
        self.minsize(min(980, w), min(620, h))
        if sh < 820:
            self.after(50, lambda: self.state("zoomed"))
        self.configure(fg_color=T.INK)
        self._set_icon()

        self.portdb = PortDB()
        self.portdb.load(resource_path("app/data/ports.json"))
        self.oui = _load_json(resource_path("app/data/oui.json"))
        self.session = Session()

        self._build_header()
        self.body = ctk.CTkFrame(self, fg_color=T.INK, corner_radius=0)
        self.body.pack(fill="both", expand=True)
        self.screen: ctk.CTkFrame | None = None
        self.show("adapter")

    # ── chrome ────────────────────────────────────────────────────────────
    def _set_icon(self) -> None:
        try:
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("netprobe.scanner")
        except Exception:
            pass
        self._icon = ImageTk.PhotoImage(app_icon_image(64))
        self.wm_iconphoto(True, self._icon)
        ico = resource_path("app/data/netprobe.ico")
        if os.path.exists(ico):
            self.after(250, lambda: self.iconbitmap(ico))

    def _build_header(self) -> None:
        bar = ctk.CTkFrame(self, fg_color=T.INK, corner_radius=0, height=72)
        bar.pack(fill="x")
        bar.pack_propagate(False)
        brand = ctk.CTkFrame(bar, fg_color="transparent")
        brand.pack(side="left", padx=T.PAD)
        ctk.CTkLabel(brand, text="NetProbe", font=T.font(22, "bold", T.DISPLAY),
                     text_color=T.TEXT).pack(side="left")
        ctk.CTkLabel(brand, text="  scanner porte", font=T.small(),
                     text_color=T.FAINT).pack(side="left", pady=(6, 0))

        self.restart_btn = T.ghost_button(bar, "Nuova scansione", self.restart, width=150, height=38)

        self.stepper = ctk.CTkFrame(bar, fg_color="transparent")
        self.stepper.pack(side="right", padx=T.PAD)
        self._step_labels = []
        for i, name in enumerate(STEPS):
            dot = ctk.CTkLabel(self.stepper, text=str(i + 1), width=24, height=24,
                               corner_radius=12, font=T.font(12, "bold"))
            dot.pack(side="left", padx=(14 if i else 0, 6))
            lbl = ctk.CTkLabel(self.stepper, text=name, font=T.small())
            lbl.pack(side="left")
            self._step_labels.append((dot, lbl))
        ctk.CTkFrame(self, fg_color=T.LINE, height=1, corner_radius=0).pack(fill="x")

    def _set_step(self, index: int) -> None:
        for i, (dot, lbl) in enumerate(self._step_labels):
            if i < index:
                dot.configure(fg_color=T.PHOSPHOR_DIM, text_color=T.TEXT, text="✓")
                lbl.configure(text_color=T.MUTED)
            elif i == index:
                dot.configure(fg_color=T.AMBER, text_color=T.AMBER_INK, text=str(i + 1))
                lbl.configure(text_color=T.TEXT)
            else:
                dot.configure(fg_color=T.RAISED, text_color=T.FAINT, text=str(i + 1))
                lbl.configure(text_color=T.FAINT)
        if index >= 3:
            self.restart_btn.pack(side="right", padx=(0, T.PAD), before=self.stepper)
        else:
            self.restart_btn.pack_forget()

    # ── routing ───────────────────────────────────────────────────────────
    def show(self, name: str) -> None:
        from app.ui.matrix_loader import ScanScreen
        from app.ui.screen_adapter import AdapterScreen
        from app.ui.screen_details import DetailsScreen
        from app.ui.screen_results import ResultsScreen
        from app.ui.screen_target import TargetScreen

        screens = {
            "adapter": (AdapterScreen, 0), "target": (TargetScreen, 1),
            "scan": (ScanScreen, 2), "results": (ResultsScreen, 3),
            "details": (DetailsScreen, 3),
        }
        cls, step = screens[name]
        if self.screen is not None:
            if hasattr(self.screen, "dispose"):
                self.screen.dispose()
            self.screen.destroy()
        self._set_step(step)
        self.screen = cls(self.body, self)
        self.screen.pack(fill="both", expand=True)

    def restart(self) -> None:
        self.session = Session()
        self.show("adapter")


def _load_json(path: str) -> dict:
    import json
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def main() -> None:
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    except Exception:
        pass
    App().mainloop()


if __name__ == "__main__":
    main()
