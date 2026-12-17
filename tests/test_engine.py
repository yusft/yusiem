from datetime import datetime, timedelta
from pathlib import Path

from yusiem import Engine, Event, load_rules
from yusiem.parsers import parse_file

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "rules"


def _alert_ids(log):
    alerts = Engine(load_rules(RULES)).run(parse_file(log))
    return {a.rule_id for a in alerts}


def test_linux_bruteforce_ve_indirme():
    ids = _alert_ids(ROOT / "samples" / "auth.log")
    assert "ssh-bruteforce" in ids
    assert "download-pipe-shell" in ids


def test_windows_tespitleri():
    ids = _alert_ids(ROOT / "samples" / "windows.jsonl")
    assert {"win-logon-bruteforce", "offensive-tool",
            "encoded-powershell", "win-log-cleared"} <= ids


def test_esik_altinda_alarm_yok():
    # 4 başarısız deneme eşiği (5) aşmaz -> alarm yok.
    rules = [r for r in load_rules(RULES) if r.id == "ssh-bruteforce"]
    base = datetime(2026, 1, 1, 0, 0, 0)
    events = [Event(ts=base + timedelta(seconds=10 * i),
                    event="ssh_auth_fail", src_ip="1.2.3.4") for i in range(4)]
    assert Engine(rules).run(events) == []


def test_esik_pencere_disinda_sayilmaz():
    # 5 deneme ama 5 dakikaya yayılmış -> tek pencerede eşik dolmaz.
    rules = [r for r in load_rules(RULES) if r.id == "ssh-bruteforce"]
    base = datetime(2026, 1, 1, 0, 0, 0)
    events = [Event(ts=base + timedelta(minutes=2 * i),
                    event="ssh_auth_fail", src_ip="1.2.3.4") for i in range(5)]
    assert Engine(rules).run(events) == []
