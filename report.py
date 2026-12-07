"""report.py — render detections as a Markdown incident report."""
from __future__ import annotations

from datetime import UTC, datetime

from rules import Detection


def _fmt(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%d %H:%M:%S UTC")


def render_report(detections: list[Detection], total_events: int) -> str:
    now = datetime.now(UTC)
    lines = [
        "# Sentinel SIEM — Incident Report",
        "",
        f"- Generated: {_fmt(now)}",
        f"- Events analysed: {total_events}",
        f"- Detections: {len(detections)}",
        "",
        "## Summary",
        "",
        "| # | Severity | Rule | MITRE | Source IP | Last seen |",
        "|---|----------|------|-------|-----------|-----------|",
    ]

    for index, detection in enumerate(detections, start=1):
        lines.append(
            f"| {index} | {detection.severity.upper()} | {detection.title} | "
            f"{detection.mitre_id} | `{detection.src_ip}` | {_fmt(detection.last_seen)} |"
        )

    if not detections:
        lines.extend(["", "No detections. No rule thresholds were crossed."])

    for index, detection in enumerate(detections, start=1):
        lines.extend(
            [
                "",
                f"## {index}. {detection.title} — {detection.severity.upper()}",
                "",
                f"- **Rule:** {detection.rule_id}",
                f"- **MITRE ATT&CK:** {detection.mitre_id}",
                f"- **Source IP:** `{detection.src_ip}`",
                f"- **First seen:** {_fmt(detection.first_seen)}",
                f"- **Last seen:** {_fmt(detection.last_seen)}",
                f"- **Events in evidence:** {len(detection.evidence)}",
                "",
                f"**What happened:** {detection.description}",
                "",
                "**Recommended response:**",
                "- Confirm whether the activity is authorised (change window, pentest).",
                "- Block or rate-limit the source IP at the firewall if hostile.",
                "- Check whether any login succeeded and reset affected credentials.",
                "- Preserve the raw evidence and escalate to a senior analyst.",
                "",
                "**Evidence (first 5 events):**",
                "```",
            ]
        )
        for event in detection.evidence[:5]:
            lines.append(event.raw or f"{event.ts.isoformat()} {event.source}")
        lines.append("```")

    return "\n".join(lines) + "\n"