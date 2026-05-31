#!/usr/bin/env bash
# Post-run: render summary, grade, update audit-state.json
set -euo pipefail

RUN_DIR="${1:?runDir required}"
WORKSPACE_DIR="${2:-}"

RUN_DIR="$(cd "$RUN_DIR" && pwd)"
STATE_FILE="$RUN_DIR/audit-state.json"
TP_DIR="$RUN_DIR/tp"

if [[ ! -f "$STATE_FILE" ]]; then
  echo "orchestrate_post_run: missing $STATE_FILE" >&2
  exit 1
fi

python3 - "$RUN_DIR" "$STATE_FILE" <<'PY'
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

run_dir = Path(sys.argv[1])
state_path = Path(sys.argv[2])
state = json.loads(state_path.read_text(encoding="utf-8"))

counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
tp_dir = run_dir / "tp"
if tp_dir.is_dir():
    for child in sorted(tp_dir.iterdir()):
        meta = child / "meta.json"
        if meta.is_file():
            sev = json.loads(meta.read_text(encoding="utf-8")).get("severity", "LOW")
            if sev in counts:
                counts[sev] += 1

state["summary"] = counts
state["grade"] = (
    "F" if counts["CRITICAL"] else
    "D" if counts["HIGH"] else
    "C" if counts["MEDIUM"] else
    "B" if counts["LOW"] else
    "A"
)
state["postProcessedAt"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
state_path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")

summary_path = run_dir / "SUMMARY.md"
lines = [
    "# Audit Summary",
    "",
    f"- Run: `{state.get('runId', '')}`",
    f"- Repo: `{state.get('repoPath', '')}`",
    f"- HEAD: `{state.get('headSha', '')}`",
    f"- Grade: **{state['grade']}**",
    "",
    "| Severity | Count |",
    "|----------|-------|",
]
for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
    lines.append(f"| {sev} | {counts[sev]} |")
lines.append("")
summary_path.write_text("\n".join(lines), encoding="utf-8")
print(f"grade={state['grade']} C={counts['CRITICAL']} H={counts['HIGH']} M={counts['MEDIUM']} L={counts['LOW']}")
PY

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VALIDATE="$SCRIPT_DIR/../validate_phase_output.py"
if [[ -x "$VALIDATE" ]] || [[ -f "$VALIDATE" ]]; then
  python3 "$VALIDATE" all "$RUN_DIR"
fi
