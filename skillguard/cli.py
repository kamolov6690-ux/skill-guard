from __future__ import annotations

import argparse
import json
import sys

from .runner import scan_target
from .sarif import build_sarif_log

SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}


def _has_at_or_above(report, threshold: str) -> bool:
    if threshold == "none":
        return False
    limit = SEVERITY_ORDER.get(threshold, 1)
    return any(SEVERITY_ORDER.get(f.severity, 4) <= limit for f in report.findings)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="skillguard",
        description="SkillGuard v1.0 — AI Agent Skill security scanner",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_parser = sub.add_parser("scan", help="Scan one or more skill targets")
    scan_parser.add_argument("targets", nargs="+")
    scan_parser.add_argument("--sarif", dest="sarif_path", default=None)
    scan_parser.add_argument(
        "--fail-on",
        default="high",
        choices=["none", "critical", "high", "medium", "low", "info"],
    )
    scan_parser.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)

    if args.command == "scan":
        exit_code = 0
        had_failures = False

        for target in args.targets:
            try:
                report = scan_target(target)
            except Exception as exc:  # noqa: BLE001
                print(f"[error] {target}: {exc}", file=sys.stderr)
                had_failures = True
                continue

            if args.json:
                print(report.model_dump_json(by_alias=True, indent=2))
            else:
                print(f"{target}: badge={report.badge} overall={report.overall}")
                for f in report.findings:
                    line = f.line_number or 0
                    print(f"  [{f.severity}] {f.id} line={line}: {f.title}")

            if args.sarif_path:
                sarif = build_sarif_log(report, target=target)
                with open(args.sarif_path, "w", encoding="utf-8") as fh:
                    json.dump(sarif, fh, indent=2, ensure_ascii=False)

            if _has_at_or_above(report, args.fail_on):
                exit_code = 1

        if had_failures:
            return 2
        return exit_code

    return 2