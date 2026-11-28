"""Database descrittivo delle porte TCP (in italiano) e suggerimenti malware."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .paths import data_path

VALID_RISKS: tuple[str, ...] = ("low", "medium", "high", "critical")
VALID_CATEGORIES: tuple[str, ...] = (
    "web", "remote-access", "file-transfer", "email", "database", "directory",
    "name-resolution", "network-infrastructure", "windows", "printing", "media-streaming",
    "iot-camera", "messaging", "monitoring", "security-vpn", "gaming", "development",
    "malware", "other",
)
_RISK_ALIASES = {"info": "low", "informational": "low", "none": "low", "basso": "low",
                 "medio": "medium", "alto": "high", "critico": "critical"}
_CATEGORY_ALIASES = {
    "file-sharing": "file-transfer", "iot": "iot-camera", "camera": "iot-camera",
    "media": "media-streaming", "streaming": "media-streaming", "vpn": "security-vpn",
    "security": "security-vpn", "dev": "development", "network-infra": "network-infrastructure",
    "network": "network-infrastructure", "dns": "name-resolution", "mail": "email",
    "remote": "remote-access", "voip": "messaging", "chat": "messaging",
}
LIST_FIELDS: tuple[str, ...] = ("common_software", "typical_devices", "recommendations", "references")
STR_FIELDS: tuple[str, ...] = ("protocol", "service", "name", "description", "category", "risk", "notes")
REQUIRED_KEYS: tuple[str, ...] = ("port",) + STR_FIELDS + LIST_FIELDS


def iana_range_label(port: int) -> str:
    if port <= 1023:
        return "Porta well-known"
    if port <= 49151:
        return "Porta registrata"
    return "Porta dinamica/privata (effimera)"


def fallback_entry(port: int) -> dict[str, Any]:
    """Voce sintetica per una porta assente dal database."""
    label = iana_range_label(port)
    return {
        "port": port,
        "protocol": "tcp",
        "service": "unknown",
        "name": f"{label} {port}",
        "description": (
            f"La porta {port} non è presente nel database di NetProbe. "
            f"Appartiene all'intervallo IANA: {label.lower()}. "
            "Il servizio in ascolto non è identificabile con certezza solo dal numero di porta."
        ),
        "category": "other",
        "risk": "medium",
        "common_software": [],
        "typical_devices": [],
        "notes": (
            "Le porte effimere sono spesso usate da applicazioni che scelgono una porta casuale "
            "(RPC dinamico, client di gioco, software P2P)." if port >= 49152 else
            "Verificare quale programma ha aperto la porta prima di considerarla sicura."
        ),
        "recommendations": [
            f"Sul dispositivo, identificare il processo in ascolto con: netstat -ano | findstr :{port}",
            "Poi risalire al programma con: tasklist /FI \"PID eq <PID>\"",
            "Se il servizio non è necessario, disattivarlo o bloccare la porta nel firewall.",
            "Se deve restare aperta, limitarne l'accesso alla sola rete locale o a IP fidati.",
        ],
        "references": [
            "https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml"
        ],
        "known": False,
    }


def normalize_entry(raw: dict[str, Any]) -> dict[str, Any] | None:
    """Valida/normalizza una voce; None se la porta non è valida."""
    try:
        port = int(raw.get("port"))
    except (TypeError, ValueError):
        return None
    if not 0 <= port <= 65535:
        return None
    entry: dict[str, Any] = dict(raw)
    entry["port"] = port
    for key in STR_FIELDS:
        value = entry.get(key)
        entry[key] = "" if value is None else str(value).strip()
    for key in LIST_FIELDS:
        value = entry.get(key)
        if isinstance(value, str):
            value = [value] if value.strip() else []
        entry[key] = [str(v).strip() for v in (value or []) if str(v).strip()]
    entry["protocol"] = (entry["protocol"] or "tcp").lower()
    entry["service"] = entry["service"] or "unknown"
    entry["name"] = entry["name"] or entry["service"]
    risk = _RISK_ALIASES.get(entry["risk"].lower(), entry["risk"].lower())
    entry["risk"] = risk if risk in VALID_RISKS else "medium"
    category = _CATEGORY_ALIASES.get(entry["category"].lower(), entry["category"].lower())
    entry["category"] = category if category in VALID_CATEGORIES else "other"
    return entry


def entry_weight(entry: dict[str, Any]) -> int:
    """Criterio di deduplica: vince la voce con description+notes più lunghe."""
    return len(entry.get("description") or "") + len(entry.get("notes") or "")


def _read_json(path: Path) -> Any:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


class PortDB:
    """Accesso alle informazioni sulle porte. `lookup` restituisce sempre un dict."""

    def __init__(self) -> None:
        self._entries: dict[int, dict[str, Any]] = {}
        self._malware: dict[int, dict[str, Any]] = {}
        self.load_error: str | None = None

    def load(self, path_to_ports_json: str | Path | None = None) -> "PortDB":
        """Carica ports.json (e malware_hints.json nella stessa cartella, se presente)."""
        path = Path(path_to_ports_json) if path_to_ports_json else data_path("ports.json")
        self._entries = {}
        try:
            data = _read_json(path)
            items = data.values() if isinstance(data, dict) else data
            for raw in items or []:
                entry = normalize_entry(raw) if isinstance(raw, dict) else None
                if entry is None:
                    continue
                old = self._entries.get(entry["port"])
                if old is None or entry_weight(entry) > entry_weight(old):
                    self._entries[entry["port"]] = entry
            self.load_error = None
        except (OSError, ValueError, TypeError) as exc:
            self.load_error = f"Impossibile caricare il database delle porte ({path.name}): {exc}"
        self._load_malware(path.with_name("malware_hints.json"))
        return self

    def _load_malware(self, path: Path) -> None:
        self._malware = {}
        if not path.exists():
            return
        try:
            data = _read_json(path)
        except (OSError, ValueError):
            return
        items = data.items() if isinstance(data, dict) else ((d.get("port"), d) for d in data or [])
        for key, value in items:
            try:
                port = int(key)
            except (TypeError, ValueError):
                continue
            if isinstance(value, dict):
                self._malware[port] = value
            elif isinstance(value, list) and value:
                self._malware[port] = {"port": port, "name": ", ".join(
                    str(v.get("name", v)) if isinstance(v, dict) else str(v) for v in value),
                    "entries": value}

    def lookup(self, port: int) -> dict[str, Any]:
        """Voce per la porta (copia); se assente, voce sintetica in italiano."""
        entry = self._entries.get(int(port))
        if entry is None:
            return fallback_entry(int(port))
        result = dict(entry)
        result.setdefault("known", True)
        return result

    def malware_hint(self, port: int) -> dict[str, Any] | None:
        hint = self._malware.get(int(port))
        return dict(hint) if hint else None

    def __contains__(self, port: object) -> bool:
        return isinstance(port, int) and port in self._entries

    def __len__(self) -> int:
        return len(self._entries)
