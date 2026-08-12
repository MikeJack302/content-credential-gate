"""Command-line interface."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .gate import Finding, ReportError, audit, compare, snapshot


def load_json(path: str) -> dict[str, Any]:
    try:
        # utf-8-sig also accepts plain UTF-8 and handles the BOM emitted by
        # Windows PowerShell's Out-File -Encoding utf8.
        value = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ReportError(f"could not read JSON from {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise ReportError(f"{path} must contain a JSON object")
    return value


def emit(value: Any, output: str | None) -> None:
    text = json.dumps(value, ensure_ascii=False, indent=2) + "\n"
    if output:
        Path(output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def text_findings(findings: list[Finding] | tuple[Finding, ...]) -> str:
    icons = {"error": "ERROR", "warning": "WARN", "info": "OK"}
    return "\n".join(f"[{icons[item.level]}] {item.code}: {item.message}" for item in findings)


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(prog="credential-gate", description="Policy gate for official c2patool JSON reports")
    sub = result.add_subparsers(dest="command", required=True)
    audit_cmd = sub.add_parser("audit", help="audit a c2patool report")
    audit_cmd.add_argument("report")
    audit_cmd.add_argument("--policy")
    audit_cmd.add_argument("--format", choices=("text", "json"), default="text")
    audit_cmd.add_argument("-o", "--output")
    snap_cmd = sub.add_parser("snapshot", help="create a semantic baseline")
    snap_cmd.add_argument("report")
    snap_cmd.add_argument("-o", "--output")
    diff_cmd = sub.add_parser("diff", help="compare a baseline with a new report")
    diff_cmd.add_argument("baseline")
    diff_cmd.add_argument("report")
    diff_cmd.add_argument("--format", choices=("text", "json"), default="text")
    return result


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        if args.command == "audit":
            policy = load_json(args.policy) if args.policy else None
            result = audit(load_json(args.report), policy)
            if args.format == "json" or args.output:
                emit(result.to_dict(), args.output)
            else:
                print("PASS" if result.passed else "FAIL")
                print(text_findings(result.findings))
            return 0 if result.passed else 2
        if args.command == "snapshot":
            emit(snapshot(load_json(args.report)), args.output)
            return 0
        findings = compare(load_json(args.baseline), load_json(args.report))
        if args.format == "json":
            emit({"schema": "content-credential-gate.diff/v1", "findings": [item.__dict__ for item in findings]}, None)
        else:
            print(text_findings(findings))
        return 2 if any(item.level == "error" for item in findings) else 0
    except ReportError as exc:
        print(f"input error: {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
