"""Design tokens for NetProbe.

Direction: a lab instrument panel. Deep ink-blue ground, amber LED accent for
actions, phosphor green reserved for "open" states and the scan loader.
"""
from __future__ import annotations

import customtkinter as ctk

# ── Colour ────────────────────────────────────────────────────────────────
INK = "#0E1621"          # window ground
PANEL = "#152030"        # panels
RAISED = "#1C2A3C"       # inputs, hovered rows
LINE = "#2A3B50"         # 1px borders
TEXT = "#E6EDF3"
MUTED = "#8A9BB0"
FAINT = "#5B6B80"

AMBER = "#F2B33D"        # primary action
AMBER_HOVER = "#FFC65C"
AMBER_PRESS = "#D99A24"
AMBER_INK = "#1A1204"    # text on amber

PHOSPHOR = "#3DDC84"     # open port / matrix
PHOSPHOR_DIM = "#1F6B43"

RISK = {
    "low": "#3DDC84",
    "medium": "#F2B33D",
    "high": "#FF8A4C",
    "critical": "#FF4D6D",
}
RISK_LABEL = {"low": "Basso", "medium": "Medio", "high": "Alto", "critical": "Critico"}

# ── Shape ─────────────────────────────────────────────────────────────────
R_CHIP = 6
R_CONTROL = 10
R_PANEL = 14

PAD = 28                 # outer content edge, same left and right
GAP = 16

# ── Type ──────────────────────────────────────────────────────────────────
DISPLAY = "Segoe UI Variable Display"
BODY = "Segoe UI Variable Text"
MONO = "Cascadia Mono"


def font(size: int = 14, weight: str = "normal", family: str = BODY) -> ctk.CTkFont:
    return ctk.CTkFont(family=family, size=size, weight=weight)


def h1() -> ctk.CTkFont:
    return font(30, "bold", DISPLAY)


def h2() -> ctk.CTkFont:
    return font(20, "bold", DISPLAY)


def h3() -> ctk.CTkFont:
    return font(15, "bold", BODY)


def body() -> ctk.CTkFont:
    return font(14)


def small() -> ctk.CTkFont:
    return font(12)


def mono(size: int = 13, weight: str = "normal") -> ctk.CTkFont:
    return font(size, weight, MONO)


def setup() -> None:
    ctk.set_appearance_mode("dark")
    ctk.set_default_color_theme("dark-blue")


# ── Reusable widgets ──────────────────────────────────────────────────────
def primary_button(master, text: str, command, width: int = 200, height: int = 44) -> ctk.CTkButton:
    btn = ctk.CTkButton(
        master, text=text, command=command, width=width, height=height,
        corner_radius=R_CONTROL, fg_color=AMBER, hover_color=AMBER_HOVER,
        text_color=AMBER_INK, text_color_disabled="#6B5A33", font=font(15, "bold"),
    )
    _press_feedback(btn, AMBER_PRESS, AMBER_HOVER)
    return btn


def ghost_button(master, text: str, command, width: int = 160, height: int = 44) -> ctk.CTkButton:
    btn = ctk.CTkButton(
        master, text=text, command=command, width=width, height=height,
        corner_radius=R_CONTROL, fg_color="transparent", hover_color=RAISED,
        border_width=1, border_color=LINE, text_color=TEXT, font=font(14, "bold"),
    )
    _press_feedback(btn, PANEL, RAISED)
    return btn


def _press_feedback(btn: ctk.CTkButton, press: str, release: str) -> None:
    """Buttons step on hover (CTk) and visibly press on click."""
    def down(_e):
        if btn.cget("state") != "disabled":
            btn.configure(hover_color=press)

    def up(_e):
        btn.configure(hover_color=release)

    btn.bind("<ButtonPress-1>", down, add="+")
    btn.bind("<ButtonRelease-1>", up, add="+")


def panel(master, **kw) -> ctk.CTkFrame:
    return ctk.CTkFrame(master, fg_color=PANEL, corner_radius=R_PANEL,
                        border_width=1, border_color=LINE, **kw)


def chip(master, text: str, colour: str, filled: bool = False) -> ctk.CTkLabel:
    return ctk.CTkLabel(
        master, text=f"  {text}  ", corner_radius=R_CHIP, height=24,
        fg_color=colour if filled else RAISED,
        text_color=AMBER_INK if filled else colour, font=font(12, "bold"),
    )
