"""Restore Italian accents the generated DB chunks wrote as plain vowels.

Only unambiguous patterns are rewritten; run before tools/merge_db.py.
Usage: python tools/fix_accents.py [--dry]
"""
from __future__ import annotations

import glob
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIELDS = ("description", "notes", "recommendations", "name")

WORDS = {
    "puo": "può", "piu": "più", "gia": "già", "perche": "perché", "poiche": "poiché",
    "affinche": "affinché", "nonche": "nonché", "cioe": "cioè", "finche": "finché",
    "pero": "però", "cosi": "così", "citta": "città", "meta": "metà",
}
# nouns in -ità; verbs that share the spelling (abilita, facilita, ...) are excluded
ITA = re.compile(r"\b(\w*(?:ilit|ivit|alit|arit|urit|orit|icit|ocit|acit|ntit|osit|egrit|iet|unit|olit|ualit|bilit))a\b",
                 re.IGNORECASE)
ITA_SKIP = {"abilita", "disabilita", "riabilita", "facilita", "agevolita", "esplicita", "implicita",
            "lecita", "illecita", "sollecita", "incita", "recita", "suscita", "ospita", "cita", "uscita", "riuscita", "vita", "partita", "gestita"}
E_VERB = re.compile(
    r"(?<=\w) e (un|una|uno|stato|stata|stati|state|possibile|necessario|necessaria|consigliabile|consigliato|"
    r"raccomandato|spesso|usato|usata|utilizzato|utilizzata|vulnerabile|disponibile|deprecato|deprecata|"
    r"obsoleto|obsoleta|progettato|progettata|noto|nota|comune|esposto|esposta|abilitato|abilitata|tipico|"
    r"tipica|presente|fondamentale|importante|essenziale|considerato|considerata|basato|basata|definito|"
    r"definita|implementato|implementata|molto|ancora|sempre|ormai|oggi|anche|tuttora|il protocollo|"
    r"il servizio|il sistema|la porta|il metodo|il demone|il server|lo standard|una porta|un protocollo|"
    r"un servizio|un sistema)\b")


def fix(text: str) -> str:
    text = re.sub(r"\b([Ee])'(?=\s|$)", lambda m: "È" if m.group(1) == "E" else "è", text)
    text = re.sub(r"(^|[.!?]\s+)E (?=[a-zà-ù])", lambda m: m.group(1) + "È ", text)
    text = re.sub(r"\b(" + "|".join(WORDS) + r")\b",
                  lambda m: _case(m.group(0), WORDS[m.group(0).lower()]), text, flags=re.IGNORECASE)
    text = ITA.sub(lambda m: m.group(0) if m.group(0).lower() in ITA_SKIP else m.group(0)[:-1] + "à", text)
    text = E_VERB.sub(lambda m: " è " + m.group(1), text)
    text = re.sub(r"\b(\w+)a' ", r"\1à ", text)
    text = re.sub(r"\b(\w+)o' ", r"\1ò ", text)
    return text


def _case(src: str, dst: str) -> str:
    return dst[0].upper() + dst[1:] if src[0].isupper() else dst


def main() -> None:
    dry = "--dry" in sys.argv
    files = glob.glob(os.path.join(ROOT, "app", "data", "chunks", "*.json"))
    changed = 0
    for path in files:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        for entry in data:
            for f in FIELDS:
                v = entry.get(f)
                if isinstance(v, str):
                    nv = fix(v)
                elif isinstance(v, list):
                    nv = [fix(x) if isinstance(x, str) else x for x in v]
                else:
                    continue
                if nv != v:
                    changed += 1
                    if dry and changed <= 15:
                        print(f"{entry.get('port')}.{f}: {str(v)[:110]}\n   -> {str(nv)[:110]}")
                    entry[f] = nv
        if not dry:
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(data, fh, ensure_ascii=False, indent=1)
    print(f"campi corretti: {changed}")


if __name__ == "__main__":
    main()
