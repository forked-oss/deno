#!/usr/bin/env python3
"""Validate audit run directory structure and audit-state.json."""
from __future__ import annotations

import json
import sys
from pathlib import Path

REQUIRED_STATE_KEYS = {"runId", "repoPath", "headSha", "phases", "summary", "completedAt"}
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


def validate_run_dir(run_dir: Path) -> list[str]:
    errors: list[str] = []
    state_path = run_dir / "audit-state.json"
    if not state_path.is_file():
        errors.append(f"missing audit-state.json in {run_dir}")
        return errors

    try:
        state = json.loads(state_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        errors.append(f"invalid audit-state.json: {exc}")
        return errors

    missing = REQUIRED_STATE_KEYS - set(state.keys())
    if missing:
        errors.append(f"audit-state.json missing keys: {sorted(missing)}")

    summary = state.get("summary", {})
    for sev in SEVERITIES:
        if sev not in summary:
            errors.append(f"summary missing severity {sev}")

    tp_dir = run_dir / "tp"
    if not tp_dir.is_dir():
        errors.append(f"missing tp/ directory in {run_dir}")
    else:
        for report in tp_dir.glob("*/report.md"):
            if not report.read_text(encoding="utf-8").strip():
                errors.append(f"empty report: {report}")

    return errors


def main() -> int:
    if len(sys.argv) < 3 or sys.argv[1] != "all":
        print("usage: validate_phase_output.py all <runDir>", file=sys.stderr)
        return 2

    run_dir = Path(sys.argv[2]).resolve()
    if not run_dir.is_dir():
        print(f"run directory not found: {run_dir}", file=sys.stderr)
        return 1

    errors = validate_run_dir(run_dir)
    if errors:
        for err in errors:
            print(err, file=sys.stderr)
        return 1

    print(f"OK: {run_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
