"""Kuralları olaylar üzerinde çalıştırıp alarm üretir."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from .event import Event
from .rules import Rule


@dataclass
class Alert:
    rule_id: str
    title: str
    level: str
    mitre: str
    ts: datetime                       # kanıttaki en erken zaman
    key: str = ""                      # eşik grubunun değeri (ör. IP)
    evidence: list[Event] = field(default_factory=list)


def _burst(events: list[Event], count: int, window: int) -> list[Event] | None:
    """Zamana göre sıralı olaylarda `window` saniyede `count` tanesini içeren
    ilk pencereyi döndürür; yoksa None."""
    events.sort(key=lambda e: e.ts)
    lo = 0
    for hi in range(len(events)):
        while (events[hi].ts - events[lo].ts).total_seconds() > window:
            lo += 1
        if hi - lo + 1 >= count:
            return events[lo:hi + 1]
    return None


class Engine:
    def __init__(self, rules: list[Rule]):
        self.rules = rules

    def run(self, events: list[Event]) -> list[Alert]:
        alerts: list[Alert] = []
        for rule in self.rules:
            matched = [e for e in events if rule.hits(e)]
            if not matched:
                continue
            if rule.timeframe and rule.group_by:
                alerts += self._threshold(rule, matched)
            else:
                alerts += [Alert(rule.id, rule.title, rule.level, rule.mitre,
                                 e.ts, evidence=[e]) for e in matched]
        alerts.sort(key=lambda a: a.ts)
        return alerts

    @staticmethod
    def _threshold(rule: Rule, matched: list[Event]) -> list[Alert]:
        groups: dict[str, list[Event]] = {}
        for e in matched:
            groups.setdefault(e.get(rule.group_by), []).append(e)
        out = []
        for key, evs in groups.items():
            burst = _burst(evs, rule.count, rule.timeframe)
            if burst:
                out.append(Alert(rule.id, rule.title, rule.level, rule.mitre,
                                 burst[0].ts, key=key, evidence=burst))
        return out
