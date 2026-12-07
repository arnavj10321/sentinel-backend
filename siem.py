"""siem.py — run the detection engine over log files and write a report."""
from __future__ import annotations

import argparse
from pathlib import Path

from parsers import parse_file
from report import render_report
from rules import DetectionEngine


def main() -> None:
    parser = argparse.ArgumentParser(description="Sentinel SIEM log analyser")
    parser.add_argument("logs", nargs="+", help="log files to analyse")
    parser.add_argument("-o", "--out", default="report.md", help="output path")
    parser.add_argument("--year", type=int, default=2026, help="syslog year")
    args = parser.parse_args()

    events = []
    for path in args.logs:
        events.extend(parse_file(path, year=args.year))

    detections = DetectionEngine().run(events)
    report = render_report(detections, len(events))
    Path(args.out).write_text(report, encoding="utf-8")

    print(f"Parsed {len(events)} events -> {len(detections)} detections")
    print(f"Report written to {args.out}")


if __name__ == "__main__":
    main()