"""test_siem.py — unit tests for each detection rule."""
from datetime import UTC, datetime, timedelta

from parsers import Event
from rules import (
    BruteForceRule,
    PortScanRule,
    SQLInjectionRule,
    SuccessAfterFailuresRule,
    WebScannerRule,
)

BASE = datetime(2026, 1, 10, 12, 0, 0, tzinfo=UTC)


def failed(ip: str, seconds: int) -> Event:
    return Event(
        ts=BASE + timedelta(seconds=seconds),
        source="sshd",
        event_type="failed_login",
        src_ip=ip,
    )


def test_brute_force_fires_at_threshold() -> None:
    events = [failed("10.0.0.9", index * 5) for index in range(5)]
    detections = BruteForceRule(threshold=5, window_seconds=60).evaluate(events)
    assert len(detections) == 1
    assert detections[0].mitre_id == "T1110"


def test_brute_force_ignores_slow_attempts() -> None:
    events = [failed("10.0.0.9", index * 120) for index in range(5)]
    assert BruteForceRule(threshold=5, window_seconds=60).evaluate(events) == []


def test_port_scan_fires_on_many_ports() -> None:
    events = [
        Event(
            ts=BASE + timedelta(seconds=index),
            source="firewall",
            event_type="network",
            src_ip="10.0.0.7",
            port=port,
        )
        for index, port in enumerate(range(20, 40))
    ]
    detections = PortScanRule(distinct_ports=15, window_seconds=30).evaluate(events)
    assert len(detections) == 1


def test_sql_injection_is_detected() -> None:
    event = Event(
        ts=BASE,
        source="apache",
        event_type="http",
        src_ip="10.0.0.8",
        path="/item?id=1%27+OR+%271%27%3D%271",
        status=500,
    )
    assert len(SQLInjectionRule().evaluate([event])) == 1


def test_scanner_user_agent_is_detected() -> None:
    event = Event(
        ts=BASE,
        source="apache",
        event_type="http",
        src_ip="10.0.0.8",
        path="/",
        user_agent="sqlmap/1.7",
    )
    assert len(WebScannerRule().evaluate([event])) == 1


def test_analyze_demo_endpoint_returns_report(client) -> None:
    response = client.get("/v1/analyze/demo")
    assert response.status_code == 200
    assert "Sentinel SIEM" in response.text
    assert "T1110" in response.text


def test_analyze_requires_authentication(client) -> None:
    response = client.post("/v1/analyze", json=["not a log line"])
    assert response.status_code == 401


def test_analyze_rejects_too_many_lines(client, auth_headers) -> None:
    response = client.post("/v1/analyze", headers=auth_headers, json=["x"] * 501)
    assert response.status_code == 413


def test_analyze_returns_mitre_detections(client, auth_headers) -> None:
    line = (
        "Jan 10 12:00:00 web01 sshd[1]: Failed password for invalid user "
        "admin from 203.0.113.66 port 40001 ssh2"
    )
    response = client.post("/v1/analyze", headers=auth_headers, json=[line] * 5)
    assert response.status_code == 200
    body = response.json()
    assert body["events_parsed"] == 5
    assert any(item["mitre_id"] == "T1110" for item in body["detections"])


def test_success_after_failures_is_detected() -> None:
    events = [failed("10.0.0.9", index * 5) for index in range(5)]
    events.append(
        Event(
            ts=BASE + timedelta(seconds=30),
            source="sshd",
            event_type="successful_login",
            src_ip="10.0.0.9",
            user="root",
        )
    )
    detections = SuccessAfterFailuresRule(failures=5, window_seconds=600).evaluate(events)
    assert len(detections) == 1
    assert detections[0].mitre_id == "T1078"