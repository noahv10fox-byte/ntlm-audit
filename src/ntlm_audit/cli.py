"""Command line interface for ntlm-audit."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence

from ntlm_audit import __version__
from ntlm_audit.core import SEVERITIES, AuditError, Finding, audit_file

FORMATS = ("text", "json")
INPUTS = ("auto", "json", "jsonl", "csv")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ntlm-audit",
        description="Audit exported NTLM authentication events for downgrade and relay risks.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("files", nargs="+", help="Exported NTLM JSON, JSONL or CSV files")
    parser.add_argument(
        "--input",
        dest="fmt",
        choices=INPUTS,
        default="auto",
        help="Force an input format instead of detecting it",
    )
    parser.add_argument("--format", choices=FORMATS, default="text", help="Output format")
    return parser


def summarize(findings: Sequence[Finding]) -> dict[str, int]:
    counts = dict.fromkeys(SEVERITIES, 0)
    for finding in findings:
        counts[finding.severity] += 1
    counts["total"] = sum(counts[severity] for severity in SEVERITIES)
    return counts


def render_text(findings: Sequence[Finding]) -> str:
    if not findings:
        return "No findings."
    lines = ["Findings:"]
    for finding in findings:
        lines.append(
            f"  [{finding.severity}] {finding.code} {finding.location()}: {finding.message}"
        )
    counts = summarize(findings)
    summary = ", ".join(f"{counts[severity]} {severity}" for severity in SEVERITIES)
    lines.append("")
    lines.append(f"Summary: {summary} - {counts['total']} finding(s)")
    return "\n".join(lines)


def render_json(findings: Sequence[Finding]) -> str:
    payload = {
        "schema_version": 1,
        "findings": [finding.to_dict() for finding in findings],
        "summary": summarize(findings),
    }
    return json.dumps(payload, indent=2)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    findings: list[Finding] = []
    try:
        for path in args.files:
            findings.extend(audit_file(path, args.fmt))
    except AuditError as exc:
        print(f"ntlm-audit: error: {exc}", file=sys.stderr)
        return 2
    findings.sort(
        key=lambda finding: (
            SEVERITIES.index(finding.severity),
            finding.source,
            finding.event,
            finding.code,
        )
    )
    if args.format == "json":
        print(render_json(findings))
    else:
        print(render_text(findings))
    blocking = any(finding.severity in ("critical", "high") for finding in findings)
    return 1 if blocking else 0


if __name__ == "__main__":
    sys.exit(main())
