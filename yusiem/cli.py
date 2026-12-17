"""Komut satırı: yusiem <log> [--rules yol] [--json]"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from .engine import Engine
from .parsers import parse_file
from .rules import load_rules

_DEFAULT_RULES = Path(__file__).resolve().parent.parent / "rules"
_LEVELS = {"critical": "KRITIK", "high": "YUKSEK", "medium": "ORTA", "low": "DUSUK"}


def _line(alert) -> str:
    detail = alert.key or (alert.evidence[0].user or alert.evidence[0].src_ip)
    extra = f"  [{len(alert.evidence)} olay]" if len(alert.evidence) > 1 else ""
    mitre = f"  {alert.mitre}" if alert.mitre else ""
    return (f"{alert.ts:%Y-%m-%d %H:%M:%S}  {_LEVELS.get(alert.level, alert.level):6}  "
            f"{alert.title}  ({detail}){extra}{mitre}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="yusiem", description="Log kural motoru / mini SIEM")
    ap.add_argument("log", help="Log dosyası (.log linux, .json/.jsonl windows)")
    ap.add_argument("--rules", default=str(_DEFAULT_RULES), help="Kural dosyası veya klasörü")
    ap.add_argument("--json", action="store_true", help="Alarmları JSON ver")
    args = ap.parse_args(argv)
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

    events = parse_file(args.log)
    alerts = Engine(load_rules(args.rules)).run(events)

    if args.json:
        print(json.dumps([{
            "rule_id": a.rule_id, "title": a.title, "level": a.level,
            "mitre": a.mitre, "time": a.ts.isoformat(), "key": a.key,
            "evidence": [e.raw for e in a.evidence],
        } for a in alerts], ensure_ascii=False, indent=2))
        return 0

    print(f"{len(events)} olay okundu, {len(alerts)} alarm uretildi.")
    print("=" * 60)
    for a in alerts:
        print(_line(a))
    by_level = Counter(a.level for a in alerts)
    if by_level:
        print("=" * 60)
        print("Ozet: " + ", ".join(f"{_LEVELS.get(k, k)}={v}" for k, v in by_level.most_common()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
