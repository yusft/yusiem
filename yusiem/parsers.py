"""Ham logları Event listesine çevirir: Linux syslog ve Windows/Sysmon JSON."""
from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path

from .event import Event

# --- Linux auth.log / syslog ---
# "Dec 16 02:11:05 host sshd[123]: mesaj"
_SYSLOG = re.compile(
    r"^(?P<mon>\w{3})\s+(?P<day>\d+)\s(?P<time>\d{2}:\d{2}:\d{2})\s"
    r"(?P<host>\S+)\s(?P<proc>[\w/-]+)(?:\[\d+\])?:\s(?P<msg>.*)$")
_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct",
     "Nov", "Dec"], 1)}

_FAIL = re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)")
_OK = re.compile(r"Accepted password for (?P<user>\S+) from (?P<ip>[\d.]+)")
# sudo satırında proc adı ("sudo") zaten ayrıldığı için mesaj "kullanıcı : ... COMMAND=..." ile başlar.
_SUDO = re.compile(r"^\s*(?P<user>\w+) :.*COMMAND=(?P<cmd>.*)$")

# EventID -> normalleştirilmiş tür
_WIN_EVENTS = {
    4625: "win_logon_fail", 4624: "win_logon_ok", 4688: "win_process",
    4672: "win_special_priv", 1102: "win_log_cleared",
    1: "sysmon_process", 3: "sysmon_network", 11: "sysmon_filecreate",
}


def parse_linux(text: str, year: int | None = None) -> list[Event]:
    year = year or datetime.now().year
    events: list[Event] = []
    for line in text.splitlines():
        m = _SYSLOG.match(line)
        if not m:
            continue
        ts = datetime(year, _MONTHS.get(m["mon"], 1), int(m["day"]),
                      *map(int, m["time"].split(":")))
        ev = Event(ts=ts, source="linux", host=m["host"], process=m["proc"],
                   raw=line)
        msg = m["msg"]
        if (f := _FAIL.search(msg)):
            ev.event, ev.user, ev.src_ip = "ssh_auth_fail", f["user"], f["ip"]
        elif (o := _OK.search(msg)):
            ev.event, ev.user, ev.src_ip = "ssh_auth_ok", o["user"], o["ip"]
        elif (s := _SUDO.search(msg)):
            ev.event, ev.user, ev.cmdline = "sudo_command", s["user"], s["cmd"].strip()
        else:
            ev.event = "syslog"
        events.append(ev)
    return events


def _load_json(text: str) -> list[dict]:
    text = text.strip()
    if text.startswith("["):
        return json.loads(text)
    return [json.loads(ln) for ln in text.splitlines() if ln.strip()]


def parse_windows(text: str) -> list[Event]:
    """PowerShell ile dışa aktarılmış temiz JSON kayıtlarını okur (bkz. README)."""
    events: list[Event] = []
    for row in _load_json(text):
        eid = int(row.get("EventID", 0))
        src = "sysmon" if eid in (1, 3, 11) else "windows"
        events.append(Event(
            ts=datetime.fromisoformat(row["Time"]),
            event=_WIN_EVENTS.get(eid, f"win_{eid}"),
            source=src,
            host=row.get("Computer", ""),
            user=row.get("User", ""),
            src_ip=row.get("IpAddress", ""),
            process=row.get("Process") or row.get("Image", ""),
            cmdline=row.get("CommandLine", ""),
            raw=json.dumps(row, ensure_ascii=False),
            extra={"event_id": eid, **{k: v for k, v in row.items()
                                       if k not in ("Time", "EventID")}},
        ))
    return events


def parse_file(path: str | Path) -> list[Event]:
    """Uzantıya göre çözümleyici seçer: .json/.jsonl Windows, diğerleri Linux."""
    p = Path(path)
    text = p.read_text(encoding="utf-8", errors="ignore")
    if p.suffix.lower() in (".json", ".jsonl"):
        return parse_windows(text)
    return parse_linux(text)
