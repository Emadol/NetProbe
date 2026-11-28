"""Risoluzione dei percorsi delle risorse (sorgente o bundle PyInstaller)."""
from __future__ import annotations

import sys
from pathlib import Path

_APP_DIR = Path(__file__).resolve().parent.parent  # .../app


def base_dir() -> Path:
    """Directory radice da cui risolvere le risorse (contiene `app/`)."""
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        return Path(meipass)
    return _APP_DIR.parent


def resource_path(rel: str | Path) -> Path:
    """Percorso assoluto di una risorsa relativa alla radice del progetto.

    Esempio: ``resource_path("app/data/ports.json")``. Funziona sia da sorgente
    sia da un eseguibile PyInstaller onefile (``sys._MEIPASS``).
    """
    rel_path = Path(rel)
    if rel_path.is_absolute():
        return rel_path
    return base_dir() / rel_path


def data_path(name: str) -> Path:
    """Scorciatoia per un file in ``app/data``."""
    return resource_path(Path("app") / "data" / name)
