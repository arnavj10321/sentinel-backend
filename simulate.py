"""simulate.py — write three sample log files that contain real attack patterns."""
from datetime import UTC, datetime, timedelta
from pathlib import Path

# All fake activity starts at this fixed time so results are repeatable.
BASE = datetime(2026, 1, 10, 12, 0, 0, tzinfo=UTC)


def syslog_time(dt: datetime) -> str:
    return dt.strftime("%b %d %H:%M:%S")


def build_auth_log() -> str:
    """8 failed SSH logins from one IP, then a success -> brute force + compromise."""
    lines: list[str] = []
    attacker = "203.0.113.66"
    moment = BASE

    for index in range(8):
        lines.append(
            f"{syslog_time(moment)} web01 sshd[1234]: Failed password for "
            f"invalid user admin from {attacker} port {40000 + index} ssh2"
        )
        moment += timedelta(seconds=5)

    lines.append(
        f"{syslog_time(moment)} web01 sshd[1234]: Accepted password for root "
        f"from {attacker} port 40100 ssh2"
    )

    normal = BASE + timedelta(minutes=5)
    lines.append(
        f"{syslog_time(normal)} web01 sshd[2000]: Accepted password for alice "
        f"from 198.51.100.20 port 51234 ssh2"
    )
    return "\n".join(lines) + "\n"


def build_access_log() -> str:
    """One SQL injection request and one sqlmap request in Apache combined format."""
    attacker = "203.0.113.66"
    moment = BASE + timedelta(minutes=1)
    lines = [
        (
            f'{attacker} - - [{moment.strftime("%d/%b/%Y:%H:%M:%S +0000")}] '
            f'"GET /item?id=1%27+OR+%271%27%3D%271 HTTP/1.1" 500 812 "-" "Mozilla/5.0"'
        ),
        (
            f"{attacker} - - ["
            f'{(moment + timedelta(seconds=2)).strftime("%d/%b/%Y:%H:%M:%S +0000")}] '
            f'"GET /admin HTTP/1.1" 404 210 "-" "sqlmap/1.7"'
        ),
        (
            f"198.51.100.20 - - ["
            f'{(moment + timedelta(seconds=5)).strftime("%d/%b/%Y:%H:%M:%S +0000")}] '
            f'"GET / HTTP/1.1" 200 5210 "-" "Mozilla/5.0"'
        ),
    ]
    return "\n".join(lines) + "\n"


def build_firewall_log() -> str:
    """One scanner hits 25 different ports in ~5 seconds -> port scan."""
    scanner = "198.51.100.9"
    moment = BASE + timedelta(minutes=2)
    lines: list[str] = []

    for port in range(1, 101, 4):
        stamp = moment.strftime("%Y-%m-%dT%H:%M:%SZ")
        lines.append(f"{stamp},{scanner},10.0.0.5,{port},TCP,ALLOW")
        moment += timedelta(milliseconds=200)

    normal = BASE + timedelta(minutes=3)
    lines.append(
        f"{normal.strftime('%Y-%m-%dT%H:%M:%SZ')},198.51.100.20,10.0.0.5,443,TCP,ALLOW"
    )
    return "\n".join(lines) + "\n"


def main() -> None:
    out = Path("logs")
    out.mkdir(exist_ok=True)
    (out / "auth.log").write_text(build_auth_log(), encoding="utf-8")
    (out / "access.log").write_text(build_access_log(), encoding="utf-8")
    (out / "firewall.log").write_text(build_firewall_log(), encoding="utf-8")
    print("Wrote logs/auth.log, logs/access.log, logs/firewall.log")


if __name__ == "__main__":
    main()