from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path


@dataclass
class Event:
    ts:datetime
    source: str
    event_type: str
    src_ip: str|None
    user: str| None=None
    method: str | None=None
    path: str | None=None
    status: int | None=None
    port: int | None=None
    action: str | None = None
    user_agent: str | None = None
    raw: str = ""

_MONTH={
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

def _parse_syslog_ts(value: str,year: int)-> datetime:
    month_name,day,clock=value.split()
    hour,minute,second=(int(part)for part in clock.split(":"))
    return datetime(
        year, _MONTH[month_name],int(day),hour,minute,second,tzinfo=UTC
    )

_SSH_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"\S+\s+sshd\[\d+\]:\s+(?P<msg>.*)$"
)
_FAIL_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)"
)
_OK_RE = re.compile(
    r"Accepted password for (?P<user>\S+) from (?P<ip>[\d.]+)"
)


def parse_ssh(line: str, year: int) -> Event | None:
    """Parse a Linux auth.log line. Returns None if it is not a login line."""
    match = _SSH_RE.match(line)
    if not match:
        return None

    ts = _parse_syslog_ts(match["ts"], year)
    message = match["msg"]

    failed = _FAIL_RE.search(message)
    if failed:
        return Event(
            ts=ts, source="sshd", event_type="failed_login",
            src_ip=failed["ip"], user=failed["user"], raw=line,
        )

    accepted = _OK_RE.search(message)
    if accepted:
        return Event(
            ts=ts, source="sshd", event_type="successful_login",
            src_ip=accepted["ip"], user=accepted["user"], raw=line,
        )

    return None


_APACHE_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+) [^"]*" (?P<status>\d{3}) \d+ '
    r'"[^"]*" "(?P<ua>[^"]*)"'
)


def parse_apache(line: str) -> Event | None:
    """Parse an Apache/Nginx combined access-log line."""
    match = _APACHE_RE.match(line)
    if not match:
        return None

    ts = datetime.strptime(match["ts"], "%d/%b/%Y:%H:%M:%S %z")
    return Event(
        ts=ts, source="apache", event_type="http", src_ip=match["ip"],
        method=match["method"], path=match["path"], status=int(match["status"]),
        user_agent=match["ua"], raw=line,
    )


def parse_firewall(line: str) -> Event | None:
    """Parse CSV firewall lines: timestamp,src,dst,port,proto,action."""
    parts = [part.strip() for part in line.split(",")]
    if len(parts) < 6:
        return None

    try:
        ts = datetime.fromisoformat(parts[0])
        port = int(parts[3])
    except ValueError:
        return None

    return Event(
        ts=ts, source="firewall", event_type="network", src_ip=parts[1],
        port=port, action=parts[5], raw=line,
    )


def parse_line(line: str, year: int = 2026) -> Event | None:
    """Guess the log format and send the line to the right parser."""
    line = line.strip()
    if not line:
        return None
    if "sshd[" in line:
        return parse_ssh(line, year)
    if re.match(r"^\S+ \S+ \S+ \[", line):
        return parse_apache(line)
    if line.count(",") >= 5:
        return parse_firewall(line)
    return None


def parse_file(path: str | Path, year: int = 2026) -> list[Event]:
    """Read a whole log file and return every line that parsed."""
    events: list[Event] = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        event = parse_line(line, year)
        if event is not None:
            events.append(event)
    return events