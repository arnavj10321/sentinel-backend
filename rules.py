"""rules.py — detection rules. Each rule reads Events and returns Detections."""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from urllib.parse import unquote_plus

from parsers import Event

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class Detection:
    rule_id: str
    title: str
    severity: str
    mitre_id: str
    description: str
    src_ip: str
    first_seen: datetime
    last_seen: datetime
    evidence: list[Event]

    def to_dict(self) -> dict[str, object]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "mitre_id": self.mitre_id,
            "src_ip": self.src_ip,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "event_count": len(self.evidence),
            "description": self.description,
        }


class Rule:
    rule_id = "R-000"
    title = "base"
    severity = "low"
    mitre_id = "T0000"
    description = ""

    def evaluate(self, events: list[Event]) -> list[Detection]:
        raise NotImplementedError

    def _detection(self, src_ip: str, evidence: list[Event]) -> Detection:
        return Detection(
            rule_id=self.rule_id,
            title=self.title,
            severity=self.severity,
            mitre_id=self.mitre_id,
            description=self.description,
            src_ip=src_ip,
            first_seen=min(event.ts for event in evidence),
            last_seen=max(event.ts for event in evidence),
            evidence=evidence,
        )


class BruteForceRule(Rule):
    rule_id = "R-001"
    title = "SSH brute-force"
    severity = "high"
    mitre_id = "T1110"
    description = "Multiple failed SSH logins from one IP inside a short window."

    def __init__(self, threshold: int = 5, window_seconds: int = 60) -> None:
        self.threshold = threshold
        self.window = timedelta(seconds=window_seconds)

    def evaluate(self, events: list[Event]) -> list[Detection]:
        by_ip: dict[str, list[Event]] = defaultdict(list)
        for event in events:
            if event.event_type == "failed_login" and event.src_ip:
                by_ip[event.src_ip].append(event)

        detections: list[Detection] = []
        for ip, ip_events in by_ip.items():
            ip_events.sort(key=lambda event: event.ts)
            window: list[Event] = []
            for event in ip_events:
                window.append(event)
                window = [
                    old for old in window if event.ts - old.ts <= self.window
                ]
                if len(window) >= self.threshold:
                    detections.append(self._detection(ip, list(window)))
                    break
        return detections


class PortScanRule(Rule):
    rule_id = "R-002"
    title = "Port scan"
    severity = "medium"
    mitre_id = "T1046"
    description = "One IP contacted many different ports in a short window."

    def __init__(self, distinct_ports: int = 15, window_seconds: int = 30) -> None:
        self.distinct_ports = distinct_ports
        self.window = timedelta(seconds=window_seconds)

    def evaluate(self, events: list[Event]) -> list[Detection]:
        by_ip: dict[str, list[Event]] = defaultdict(list)
        for event in events:
            if event.event_type == "network" and event.src_ip and event.port is not None:
                by_ip[event.src_ip].append(event)

        detections: list[Detection] = []
        for ip, ip_events in by_ip.items():
            ip_events.sort(key=lambda event: event.ts)
            window: list[Event] = []
            for event in ip_events:
                window.append(event)
                window = [
                    old for old in window if event.ts - old.ts <= self.window
                ]
                ports = {old.port for old in window}
                if len(ports) >= self.distinct_ports:
                    detections.append(self._detection(ip, list(window)))
                    break
        return detections


_SQLI_PATTERNS = [
    re.compile(r"'?\bor\b\s*'?1'?\s*=\s*'?1"),
    re.compile(r"union\s+select"),
    re.compile(r";\s*drop\s+table"),
    re.compile(r"information_schema"),
    re.compile(r"sleep\s*\(\s*\d+\s*\)"),
    re.compile(r"benchmark\s*\("),
]


class SQLInjectionRule(Rule):
    rule_id = "R-003"
    title = "SQL injection attempt"
    severity = "high"
    mitre_id = "T1190"
    description = "A web request contained SQL injection patterns."

    def evaluate(self, events: list[Event]) -> list[Detection]:
        detections: list[Detection] = []
        for event in events:
            if event.event_type != "http" or not event.path:
                continue
            target = unquote_plus(event.path).lower()
            if any(pattern.search(target) for pattern in _SQLI_PATTERNS):
                detections.append(self._detection(event.src_ip or "unknown", [event]))
        return detections


_SCANNER_TOOLS = (
    "sqlmap", "nikto", "nmap", "masscan", "gobuster",
    "dirbuster", "acunetix", "nessus", "wfuzz",
)


class WebScannerRule(Rule):
    rule_id = "R-004"
    title = "Web scanner detected"
    severity = "medium"
    mitre_id = "T1595"
    description = "User-Agent matched a known scanning tool."

    def evaluate(self, events: list[Event]) -> list[Detection]:
        detections: list[Detection] = []
        for event in events:
            if event.event_type != "http" or not event.user_agent:
                continue
            agent = event.user_agent.lower()
            if any(tool in agent for tool in _SCANNER_TOOLS):
                detections.append(self._detection(event.src_ip or "unknown", [event]))
        return detections


class SuccessAfterFailuresRule(Rule):
    rule_id = "R-005"
    title = "Possible account compromise"
    severity = "critical"
    mitre_id = "T1078"
    description = "A successful login followed several failed logins from the same IP."

    def __init__(self, failures: int = 5, window_seconds: int = 600) -> None:
        self.failures = failures
        self.window = timedelta(seconds=window_seconds)

    def evaluate(self, events: list[Event]) -> list[Detection]:
        by_ip: dict[str, list[Event]] = defaultdict(list)
        for event in events:
            if event.src_ip and event.event_type in {
                "failed_login",
                "successful_login",
            }:
                by_ip[event.src_ip].append(event)

        detections: list[Detection] = []
        for ip, ip_events in by_ip.items():
            ip_events.sort(key=lambda event: event.ts)
            failures: list[Event] = []
            for event in ip_events:
                if event.event_type == "failed_login":
                    failures.append(event)
                    failures = [
                        old for old in failures if event.ts - old.ts <= self.window
                    ]
                elif event.event_type == "successful_login" and len(failures) >= self.failures:
                    detections.append(self._detection(ip, failures + [event]))
                    break
        return detections


def default_rules() -> list[Rule]:
    return [
        BruteForceRule(),
        PortScanRule(),
        SQLInjectionRule(),
        WebScannerRule(),
        SuccessAfterFailuresRule(),
    ]


class DetectionEngine:
    def __init__(self, rules: list[Rule] | None = None) -> None:
        self.rules = rules if rules is not None else default_rules()

    def run(self, events: list[Event]) -> list[Detection]:
        detections: list[Detection] = []
        for rule in self.rules:
            detections.extend(rule.evaluate(events))
        detections.sort(
            key=lambda item: (SEVERITY_ORDER[item.severity], item.last_seen),
            reverse=True,
        )
        return detections

    