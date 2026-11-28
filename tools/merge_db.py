"""Unisce i chunk generati in app/data/ports.json e app/data/malware_hints.json.

Uso:  python tools/merge_db.py [--data-dir app/data]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.core.portdb import REQUIRED_KEYS, entry_weight, normalize_entry  # noqa: E402

_MALWARE_NAME_KEYS = ("name", "malware", "family", "trojan")


def _load(path: Path) -> Any:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _write(path: Path, data: Any) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=1)
        fh.write("\n")
    tmp.replace(path)


def merge_ports(chunk_files: list[Path]) -> tuple[list[dict], list[str]]:
    """Restituisce (voci deduplicate ordinate per porta, avvisi)."""
    best: dict[int, dict] = {}
    warnings: list[str] = []
    for path in chunk_files:
        try:
            data = _load(path)
        except (OSError, ValueError) as exc:
            warnings.append(f"{path.name}: file non leggibile ({exc})")
            continue
        items = data.values() if isinstance(data, dict) else data
        for idx, raw in enumerate(items or []):
            if not isinstance(raw, dict):
                warnings.append(f"{path.name}[{idx}]: voce non valida (non e' un oggetto)")
                continue
            missing = [k for k in REQUIRED_KEYS if k not in raw]
            if missing:
                warnings.append(f"{path.name}[{idx}] porta {raw.get('port')}: chiavi mancanti {missing}")
            entry = normalize_entry(raw)
            if entry is None:
                warnings.append(f"{path.name}[{idx}]: porta non valida {raw.get('port')!r}")
                continue
            if raw.get("risk") != entry["risk"] or raw.get("category") != entry["category"]:
                warnings.append(f"{path.name} porta {entry['port']}: risk/category corretti in "
                                f"{entry['risk']}/{entry['category']}")
            old = best.get(entry["port"])
            if old is None or entry_weight(entry) > entry_weight(old):
                best[entry["port"]] = entry
    return [best[p] for p in sorted(best)], warnings


def _malware_name(item: dict) -> str:
    for key in _MALWARE_NAME_KEYS:
        if item.get(key):
            return str(item[key])
    return "Malware sconosciuto"


def merge_malware(chunk: Path, existing: dict[str, Any] | None = None) -> dict[str, dict]:
    """Raggruppa per porta le voci malware (lista o dict) in {"porta": {...}}."""
    merged: dict[str, dict] = dict(existing or {})
    data = _load(chunk)
    items = (data.values() if isinstance(data, dict) and all(isinstance(v, dict) for v in data.values())
             else data)
    for item in items or []:
        if not isinstance(item, dict):
            continue
        try:
            port = int(item.get("port"))
        except (TypeError, ValueError):
            continue
        key = str(port)
        cur = merged.get(key) or {"port": port, "name": "", "entries": []}
        entries = [e for e in cur.get("entries", []) if e != item] + [item]
        names = list(dict.fromkeys(_malware_name(e) for e in entries))
        cur.update({"port": port, "name": ", ".join(names), "entries": entries})
        for field in ("description", "risk", "notes"):
            if item.get(field) and len(str(item[field])) > len(str(cur.get(field, ""))):
                cur[field] = item[field]
        merged[key] = cur
    return dict(sorted(merged.items(), key=lambda kv: int(kv[0])))


def run(data_dir: Path) -> int:
    chunks_dir = data_dir / "chunks"
    chunk_files = sorted(chunks_dir.glob("ports_*.json"))
    if not chunk_files:
        print(f"Nessun file ports_*.json in {chunks_dir}")
    else:
        entries, warnings = merge_ports(chunk_files)
        for w in warnings:
            print("AVVISO:", w)
        _write(data_dir / "ports.json", entries)
        print(f"ports.json: {len(entries)} porte da {len(chunk_files)} file")
    malware_chunk = chunks_dir / "malware_lowports.json"
    if malware_chunk.exists():
        out = data_dir / "malware_hints.json"
        existing = _load(out) if out.exists() else None
        hints = merge_malware(malware_chunk, existing if isinstance(existing, dict) else None)
        _write(out, hints)
        print(f"malware_hints.json: {len(hints)} porte")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Unisce i chunk del database delle porte.")
    parser.add_argument("--data-dir", type=Path, default=ROOT / "app" / "data")
    args = parser.parse_args(argv)
    return run(args.data_dir)


if __name__ == "__main__":
    raise SystemExit(main())
