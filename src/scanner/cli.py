"""Command-line entry point: ``scanner scan-logs samples/auth.log``."""

from __future__ import annotations

import argparse
import sys
from datetime import timedelta
from pathlib import Path
from typing import Sequence

from scanner import __version__
from scanner.logs.detectors import BruteForceDetector
from scanner.logs.parsers import PARSERS, ParseStats
from scanner.models import Finding, Severity
from scanner.report import render_json, render_text

EXIT_OK = 0
EXIT_FINDINGS = 1  # --fail-on threshold was met (useful in CI / scheduled jobs)
EXIT_ERROR = 2


def _severity(value: str) -> Severity:
    try:
        return Severity.parse(value)
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e)) from None


def _positive_int(value: str) -> int:
    n = int(value)
    if n < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return n


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scanner", description="Automated vulnerability and log scanner."
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    logs = sub.add_parser("scan-logs", help="Scan log files for suspicious activity.")
    logs.add_argument("paths", nargs="+", type=Path, help="Log file(s) to scan.")
    logs.add_argument("--format", choices=sorted(PARSERS), default="ssh-auth",
                      help="Log format (default: ssh-auth).")
    logs.add_argument("--year", type=int,
                      help="Year of the first log line (syslog omits it; default: current year).")
    logs.add_argument("--threshold", type=_positive_int, default=5,
                      help="Failed logins within the window that trigger an alert (default: 5).")
    logs.add_argument("--window", type=_positive_int, default=60,
                      help="Sliding window in seconds (default: 60).")
    logs.add_argument("--output", choices=["text", "json"], default="text")
    logs.add_argument("--min-severity", type=_severity, default=Severity.INFO,
                      help="Hide findings below this severity.")
    logs.add_argument("--fail-on", type=_severity,
                      help="Exit with code 1 if any finding is at or above this severity.")
    return parser


def scan_logs(args: argparse.Namespace) -> int:
    parser_cls = PARSERS[args.format]
    detector = BruteForceDetector(threshold=args.threshold, window=timedelta(seconds=args.window))

    findings: list[Finding] = []
    stats: dict[str, ParseStats] = {}
    for path in args.paths:
        if not path.is_file():
            print(f"scanner: error: no such file: {path}", file=sys.stderr)
            return EXIT_ERROR
        log_parser = parser_cls(year=args.year)
        try:
            events = list(log_parser.parse_file(path))
        except OSError as e:
            print(f"scanner: error: cannot read {path}: {e}", file=sys.stderr)
            return EXIT_ERROR
        stats[str(path)] = log_parser.stats
        findings.extend(detector.detect(events))

    findings = [f for f in findings if f.severity >= args.min_severity]
    findings.sort(key=lambda f: (-f.severity, f.first_seen))

    render = render_json if args.output == "json" else render_text
    print(render(findings, stats))

    if args.fail_on is not None and any(f.severity >= args.fail_on for f in findings):
        return EXIT_FINDINGS
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "scan-logs":
        return scan_logs(args)
    return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
