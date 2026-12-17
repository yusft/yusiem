"""Tespit kuralları. Sigma mantığının (selection + eşik) JSON alt kümesi.

Bir seçim sözlüğü, anahtarlarının VE'lenmesidir. Anahtar `alan|op` biçiminde:
op yoksa tam eşitlik; contains/startswith/endswith/re/in desteklenir.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from .event import Event


def _match_one(ev: Event, key: str, want) -> bool:
    field_name, _, op = key.partition("|")
    value = ev.get(field_name)
    if op in ("", "equals"):
        return value == str(want)
    if op == "contains":
        return str(want).lower() in value.lower()
    if op == "startswith":
        return value.lower().startswith(str(want).lower())
    if op == "endswith":
        return value.lower().endswith(str(want).lower())
    if op == "re":
        return re.search(str(want), value) is not None
    if op == "in":
        return value in [str(x) for x in want]
    raise ValueError(f"bilinmeyen operatör: {op}")


def _selection_matches(ev: Event, selection: dict) -> bool:
    return all(_match_one(ev, k, v) for k, v in selection.items())


def _seconds(s: str) -> int:
    unit = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    return int(s[:-1]) * unit[s[-1]]


@dataclass
class Rule:
    id: str
    title: str
    level: str = "medium"
    mitre: str = ""
    selection: dict = field(default_factory=dict)
    filter: dict = field(default_factory=dict)   # eşleşirse olayı eler (NOT)
    group_by: str = ""                            # eşik: hangi alana göre say
    count: int = 1
    timeframe: int = 0                            # saniye; 0 = eşiksiz

    @classmethod
    def from_dict(cls, d: dict) -> "Rule":
        det = d.get("detection", {})
        th = det.get("threshold", {})
        return cls(
            id=d["id"], title=d["title"], level=d.get("level", "medium"),
            mitre=d.get("mitre", ""),
            selection=det.get("sel", {}), filter=det.get("filter", {}),
            group_by=th.get("group_by", ""), count=th.get("count", 1),
            timeframe=_seconds(det["timeframe"]) if "timeframe" in det else 0,
        )

    def hits(self, ev: Event) -> bool:
        if not _selection_matches(ev, self.selection):
            return False
        if self.filter and _selection_matches(ev, self.filter):
            return False
        return True


def load_rules(path: str | Path) -> list[Rule]:
    """Tek bir .json kuralı ya da kurallar klasörünü yükler."""
    p = Path(path)
    files = sorted(p.glob("*.json")) if p.is_dir() else [p]
    return [Rule.from_dict(json.loads(f.read_text(encoding="utf-8"))) for f in files]
