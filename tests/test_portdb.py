from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from app.core.paths import resource_path
from app.core.portdb import PortDB, fallback_entry


def _load_merge_db():
    import importlib.util

    path = Path(__file__).resolve().parent.parent / "tools" / "merge_db.py"
    spec = importlib.util.spec_from_file_location("merge_db", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


merge_db = _load_merge_db()


def _entry(port: int, desc: str, notes: str = "", **extra) -> dict:
    base = {
        "port": port, "protocol": "tcp", "service": f"svc{port}", "name": f"Servizio {port}",
        "description": desc, "category": "web", "risk": "low", "common_software": ["x"],
        "typical_devices": ["router"], "notes": notes, "recommendations": ["r"], "references": [],
    }
    base.update(extra)
    return base


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    chunks = tmp_path / "chunks"
    chunks.mkdir()
    (chunks / "ports_0_1023.json").write_text(json.dumps([
        _entry(22, "SSH breve"),
        _entry(80, "HTTP", risk="ALTISSIMO", category="sconosciuta"),
        {"port": 21, "service": "ftp", "description": "FTP senza liste"},
        {"port": "abc", "description": "non valida"},
    ]), encoding="utf-8")
    (chunks / "ports_1024_9999.json").write_text(json.dumps([
        _entry(22, "SSH descrizione molto piu' lunga e completa", "note aggiuntive"),
        _entry(3389, "RDP", risk="high", category="remote-access"),
    ]), encoding="utf-8")
    (chunks / "malware_lowports.json").write_text(json.dumps([
        {"port": 31337, "name": "Back Orifice", "description": "Trojan storico"},
        {"port": 31337, "name": "Elite", "description": "x"},
        {"port": 12345, "name": "NetBus"},
    ]), encoding="utf-8")
    return tmp_path


def test_merge_script(data_dir: Path):
    assert merge_db.main(["--data-dir", str(data_dir)]) == 0
    ports = json.loads((data_dir / "ports.json").read_text(encoding="utf-8"))
    by_port = {e["port"]: e for e in ports}
    assert [e["port"] for e in ports] == [21, 22, 80, 3389]
    assert by_port[22]["description"].startswith("SSH descrizione molto")
    assert by_port[80]["risk"] == "medium" and by_port[80]["category"] == "other"
    assert by_port[21]["common_software"] == [] and by_port[21]["recommendations"] == []
    malware = json.loads((data_dir / "malware_hints.json").read_text(encoding="utf-8"))
    assert set(malware) == {"12345", "31337"}
    assert "Back Orifice" in malware["31337"]["name"] and "Elite" in malware["31337"]["name"]
    merge_db.main(["--data-dir", str(data_dir)])  # idempotente
    again = json.loads((data_dir / "malware_hints.json").read_text(encoding="utf-8"))
    assert len(again["31337"]["entries"]) == 2


def test_portdb_lookup_and_malware(data_dir: Path):
    merge_db.main(["--data-dir", str(data_dir)])
    db = PortDB()
    db.load(data_dir / "ports.json")
    assert len(db) == 4
    assert db.lookup(3389)["risk"] == "high"
    assert db.lookup(22)["known"] is True
    assert db.malware_hint(31337)["port"] == 31337
    assert db.malware_hint(22) is None


@pytest.mark.parametrize("port,label", [
    (7, "Porta well-known"), (1023, "Porta well-known"), (1024, "Porta registrata"),
    (49151, "Porta registrata"), (49152, "Porta dinamica/privata (effimera)"),
    (65535, "Porta dinamica/privata (effimera)"),
])
def test_fallback_ranges(port: int, label: str):
    entry = PortDB().lookup(port)
    assert entry["name"].startswith(label)
    assert entry["service"] == "unknown" and entry["risk"] == "medium"
    assert entry["category"] == "other" and entry["known"] is False
    assert any(f"netstat -ano | findstr :{port}" in r for r in entry["recommendations"])
    assert "non è presente nel database" in entry["description"]


def test_missing_file_is_safe(tmp_path: Path):
    db = PortDB().load(tmp_path / "manca.json")
    assert len(db) == 0 and db.load_error
    assert db.lookup(80)["port"] == 80


def test_fallback_has_all_schema_keys():
    keys = {"port", "protocol", "service", "name", "description", "category", "risk",
            "common_software", "typical_devices", "notes", "recommendations", "references"}
    assert keys <= set(fallback_entry(5555))


def test_resource_path_meipass(monkeypatch, tmp_path):
    assert resource_path("app/data/x.json").parts[-3:] == ("app", "data", "x.json")
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path), raising=False)
    assert resource_path("app/data/x.json") == tmp_path / "app" / "data" / "x.json"
