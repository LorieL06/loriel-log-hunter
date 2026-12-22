"""Command line interface: ``log-hunter scan ...`` and ``log-hunter rules``.

Exit codes:
    0  scan finished, no alert at or above ``--fail-on``
    1  scan finished, at least one alert at or above ``--fail-on`` (handy in CI)
    2  usage or input error (bad arguments, unreadable file, invalid rule)
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .engine import scan
from .models import Severity
from .parsers import LOG_TYPES, ParseOptions
from .parsers.base import parse_tz
from .report import RENDERERS, navigator_layer
from .rules import RuleError, load_rules

EXIT_OK, EXIT_ALERTS, EXIT_ERROR = 0, 1, 2
SEVERITY_NAMES = [str(s) for s in Severity]


def _severity(value: str) -> Severity:
    try:
        return Severity.parse(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def _fail_on(value: str) -> Severity | None:
    return None if value.lower() == "never" else _severity(value)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="log-hunter",
        description="Detect attacker behaviour in logs and map alerts to MITRE ATT&CK.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="scan a log file or a directory of logs")
    s.add_argument("--input", "-i", required=True, type=Path, help="log file or directory")
    s.add_argument(
        "--type",
        "-t",
        default="auto",
        choices=["auto", *LOG_TYPES],
        help="log type (default: auto-detect per file)",
    )
    s.add_argument(
        "--rules", "-r", type=Path, default=None, help="rule file or directory (default: bundled rules)"
    )
    s.add_argument(
        "--format",
        "-f",
        default="table",
        choices=sorted(RENDERERS),
        help="output format: table, json, or md (incident report)",
    )
    s.add_argument("--out", "-o", type=Path, help="write the report to this file instead of stdout")
    s.add_argument("--navigator", type=Path, help="also write a MITRE ATT&CK Navigator layer JSON")
    s.add_argument(
        "--min-severity",
        type=_severity,
        default=Severity.INFO,
        metavar="LEVEL",
        help=f"only report alerts at or above LEVEL ({', '.join(SEVERITY_NAMES)})",
    )
    s.add_argument(
        "--fail-on",
        type=_fail_on,
        default=Severity.HIGH,
        metavar="LEVEL",
        help="exit with code 1 if any alert is at or above LEVEL (default: high; 'never' always exits 0)",
    )
    s.add_argument(
        "--year",
        type=int,
        default=None,
        help="year for auth.log lines, which carry none (default: current year)",
    )
    s.add_argument(
        "--tz",
        default="UTC",
        help="time zone for timestamps without an offset, e.g. UTC, +03:00, Europe/Istanbul (default: UTC)",
    )

    r = sub.add_parser("rules", help="list the loaded detection rules")
    r.add_argument("--rules", "-r", type=Path, default=None, help="rule file or directory")
    return parser


def cmd_rules(args: argparse.Namespace) -> int:
    rules = load_rules(args.rules)
    width = max(len(r.id) for r in rules)
    for rule in rules:
        kind = rule.correlation or "single"
        print(
            f"{rule.id.ljust(width)}  {str(rule.severity).ljust(8)}  {rule.technique.ljust(9)}  "
            f"{rule.tactic.ljust(20)}  {kind.ljust(9)}  {rule.title}"
        )
    return EXIT_OK


def cmd_scan(args: argparse.Namespace) -> int:
    if args.year is not None and not 1970 <= args.year <= 9999:
        raise ValueError("--year must be between 1970 and 9999")
    opts = ParseOptions(year=args.year, tz=parse_tz(args.tz))
    rules = load_rules(args.rules)
    result = scan(args.input, rules, args.type, opts)

    shown = [a for a in result.alerts if a.severity >= args.min_severity]
    text = RENDERERS[args.format](result, shown)
    if args.out:
        args.out.write_text(text, encoding="utf-8")
        print(f"report written to {args.out} ({len(shown)} alert(s))", file=sys.stderr)
    else:
        sys.stdout.write(text)
    if args.navigator:
        layer = navigator_layer(shown)
        args.navigator.write_text(json.dumps(layer, indent=2) + "\n", encoding="utf-8")
        print(f"ATT&CK Navigator layer written to {args.navigator}", file=sys.stderr)

    if args.fail_on is not None and result.count_at_least(args.fail_on):
        return EXIT_ALERTS
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "rules":
            return cmd_rules(args)
        return cmd_scan(args)
    except (RuleError, ValueError, OSError) as exc:
        print(f"log-hunter: error: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
