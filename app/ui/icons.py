"""Device icons drawn with Pillow at 4x and downsampled (crisp, no asset files)."""
from __future__ import annotations

from functools import lru_cache

import customtkinter as ctk
from PIL import Image, ImageDraw

S = 256  # drawing canvas
W = 12   # stroke width at canvas scale

LABELS = {
    "windows-pc": "PC Windows",
    "linux-server": "Server Linux",
    "mac": "Mac / dispositivo Apple",
    "router": "Router / Gateway",
    "printer": "Stampante di rete",
    "nas": "NAS / Storage",
    "ip-camera": "Telecamera IP / DVR",
    "smartphone": "Smartphone / Tablet",
    "iot": "Dispositivo IoT",
    "voip-phone": "Telefono VoIP",
    "smart-tv": "Smart TV / Media player",
    "game-console": "Console di gioco",
    "firewall": "Firewall",
    "switch": "Switch di rete",
    "database-server": "Server database",
    "web-server": "Server web",
    "mail-server": "Server di posta",
    "unknown": "Dispositivo sconosciuto",
}


def _monitor(d, c):
    d.rounded_rectangle((28, 40, 228, 170), 14, outline=c, width=W)
    d.line((128, 170, 128, 205), fill=c, width=W)
    d.line((80, 210, 176, 210), fill=c, width=W)


def _windows(d, c):
    _monitor(d, c)
    for x, y in ((98, 72), (132, 72), (98, 106), (132, 106)):
        d.rectangle((x, y, x + 26, y + 26), fill=c)


def _mac(d, c):
    _monitor(d, c)
    d.ellipse((104, 78, 152, 134), outline=c, width=W - 3)
    d.ellipse((122, 60, 138, 76), fill=c)


def _rack(d, c, units=3):
    h = 150 // units
    for i in range(units):
        y = 40 + i * (h + 8)
        d.rounded_rectangle((44, y, 212, y + h), 10, outline=c, width=W)
        d.ellipse((64, y + h // 2 - 7, 78, y + h // 2 + 7), fill=c)
        d.line((150, y + h // 2, 190, y + h // 2), fill=c, width=W - 4)


def _linux(d, c):
    _rack(d, c)


def _db(d, c):
    d.ellipse((60, 36, 196, 84), outline=c, width=W)
    d.line((60, 60, 60, 196), fill=c, width=W)
    d.line((196, 60, 196, 196), fill=c, width=W)
    d.arc((60, 100, 196, 148), 0, 180, fill=c, width=W)
    d.arc((60, 172, 196, 220), 0, 180, fill=c, width=W)


def _web(d, c):
    d.ellipse((40, 40, 216, 216), outline=c, width=W)
    d.ellipse((88, 40, 168, 216), outline=c, width=W - 3)
    d.line((40, 128, 216, 128), fill=c, width=W - 3)
    d.line((58, 84, 198, 84), fill=c, width=W - 4)
    d.line((58, 172, 198, 172), fill=c, width=W - 4)


def _mail(d, c):
    d.rounded_rectangle((32, 64, 224, 192), 12, outline=c, width=W)
    d.line((36, 70, 128, 140, 220, 70), fill=c, width=W, joint="curve")


def _router(d, c):
    d.rounded_rectangle((28, 132, 228, 200), 14, outline=c, width=W)
    for x in (60, 92, 124):
        d.ellipse((x, 160, x + 14, 174), fill=c)
    d.line((72, 132, 52, 56), fill=c, width=W)
    d.line((184, 132, 204, 56), fill=c, width=W)
    d.arc((96, 48, 160, 112), 200, 340, fill=c, width=W - 4)
    d.arc((80, 30, 176, 126), 205, 335, fill=c, width=W - 4)


def _printer(d, c):
    d.rectangle((76, 36, 180, 96), outline=c, width=W)
    d.rounded_rectangle((32, 96, 224, 180), 14, outline=c, width=W)
    d.rectangle((76, 150, 180, 220), outline=c, width=W)
    d.line((96, 178, 160, 178), fill=c, width=W - 5)
    d.line((96, 200, 144, 200), fill=c, width=W - 5)


def _nas(d, c):
    d.rounded_rectangle((60, 32, 196, 224), 14, outline=c, width=W)
    for y in (64, 112, 160):
        d.rounded_rectangle((84, y, 172, y + 32), 6, outline=c, width=W - 4)
    d.ellipse((150, 200, 164, 214), fill=c)


def _camera(d, c):
    d.rounded_rectangle((28, 56, 196, 140), 18, outline=c, width=W)
    d.ellipse((136, 78, 176, 118), outline=c, width=W - 3)
    d.line((196, 80, 228, 70), fill=c, width=W)
    d.line((112, 140, 112, 190), fill=c, width=W)
    d.line((70, 200, 154, 200), fill=c, width=W)


def _phone(d, c):
    d.rounded_rectangle((76, 24, 180, 232), 22, outline=c, width=W)
    d.line((112, 48, 144, 48), fill=c, width=W - 4)
    d.ellipse((120, 198, 136, 214), fill=c)


def _voip(d, c):
    d.rounded_rectangle((36, 96, 220, 216), 16, outline=c, width=W)
    d.arc((48, 36, 208, 132), 180, 360, fill=c, width=W + 6)
    for x in (88, 120, 152):
        for y in (132, 162, 190):
            d.ellipse((x, y, x + 14, y + 14), fill=c)


def _iot(d, c):
    d.rounded_rectangle((72, 72, 184, 184), 14, outline=c, width=W)
    d.rectangle((104, 104, 152, 152), fill=c)
    for p in (96, 128, 160):
        d.line((p, 40, p, 72), fill=c, width=W - 4)
        d.line((p, 184, p, 216), fill=c, width=W - 4)
        d.line((40, p, 72, p), fill=c, width=W - 4)
        d.line((184, p, 216, p), fill=c, width=W - 4)


def _tv(d, c):
    d.rounded_rectangle((24, 52, 232, 186), 12, outline=c, width=W)
    d.line((96, 214, 160, 214), fill=c, width=W)
    d.line((100, 186, 88, 214), fill=c, width=W - 4)
    d.line((156, 186, 168, 214), fill=c, width=W - 4)
    d.polygon(((112, 92), (112, 148), (156, 120)), fill=c)


def _console(d, c):
    d.rounded_rectangle((24, 76, 232, 184), 52, outline=c, width=W)
    d.line((64, 130, 104, 130), fill=c, width=W)
    d.line((84, 110, 84, 150), fill=c, width=W)
    d.ellipse((160, 104, 180, 124), fill=c)
    d.ellipse((184, 128, 204, 148), fill=c)


def _firewall(d, c):
    d.polygon(((128, 24), (220, 60), (210, 150), (128, 232), (46, 150), (36, 60)), outline=c, width=W)
    d.line((84, 96, 172, 96), fill=c, width=W - 4)
    d.line((76, 136, 180, 136), fill=c, width=W - 4)
    d.line((128, 96, 128, 136), fill=c, width=W - 4)
    d.line((104, 136, 104, 176), fill=c, width=W - 4)
    d.line((152, 136, 152, 176), fill=c, width=W - 4)


def _switch(d, c):
    d.rounded_rectangle((20, 92, 236, 168), 12, outline=c, width=W)
    for x in range(44, 216, 30):
        d.rectangle((x, 118, x + 18, 142), fill=c)


def _unknown(d, c):
    d.rounded_rectangle((40, 40, 216, 216), 28, outline=c, width=W)
    d.arc((92, 66, 164, 138), 200, 90, fill=c, width=W + 2)
    d.line((128, 136, 128, 160), fill=c, width=W + 2)
    d.ellipse((118, 176, 138, 196), fill=c)


DRAW = {
    "windows-pc": _windows, "mac": _mac, "linux-server": _linux,
    "database-server": _db, "web-server": _web, "mail-server": _mail,
    "router": _router, "printer": _printer, "nas": _nas, "ip-camera": _camera,
    "smartphone": _phone, "voip-phone": _voip, "iot": _iot, "smart-tv": _tv,
    "game-console": _console, "firewall": _firewall, "switch": _switch,
    "unknown": _unknown,
}


@lru_cache(maxsize=64)
def _pil(kind: str, colour: str) -> Image.Image:
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    DRAW.get(kind, _unknown)(ImageDraw.Draw(img), colour)
    return img


def device_icon(kind: str, size: int = 96, colour: str = "#F2B33D") -> ctk.CTkImage:
    img = _pil(kind, colour).resize((size * 2, size * 2), Image.LANCZOS)
    return ctk.CTkImage(light_image=img, dark_image=img, size=(size, size))


def app_icon_image(size: int = 256) -> Image.Image:
    """Window/exe icon: router glyph in amber on ink tile."""
    tile = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    ImageDraw.Draw(tile).rounded_rectangle((0, 0, S - 1, S - 1), 56, fill="#0E1621")
    glyph = _pil("router", "#F2B33D").resize((196, 196), Image.LANCZOS)
    tile.alpha_composite(glyph, (30, 26))
    return tile.resize((size, size), Image.LANCZOS)
