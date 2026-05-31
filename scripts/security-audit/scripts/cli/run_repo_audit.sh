#!/usr/bin/env bash
# Non-interactive per-repo security audit (phases 0-10 subset).
set -euo pipefail

REPO_DIR="${1:?repo path required}"
RUN_ID="${2:-}"
TOOLKIT="${TOOLKIT:-/tmp/weekly-audit-toolkit}"

REPO_DIR="$(cd "$REPO_DIR" && pwd)"
REPO_NAME="$(basename "$REPO_DIR")"

if [[ -z "$RUN_ID" ]]; then
  RUN_ID="run-$(date -u +%Y-%m-%dT%H%M%SZ)"
fi

RUN_DIR="$REPO_DIR/.audit/$RUN_ID"
mkdir -p "$RUN_DIR/tp"

export PATH="${PATH}:$(go env GOPATH 2>/dev/null)/bin"

log() { echo "[audit:$REPO_NAME] $*" >&2; }

# Phase 0: sync
HEAD_SHA=""
SKIP_REASON=""
if ! git -C "$REPO_DIR" rev-parse --is-inside-work-tree &>/dev/null; then
  SKIP_REASON="not a git repository"
else
  PULL_LOG="/tmp/git-pull-${REPO_NAME}.log"
  UPSTREAM="$(git -C "$REPO_DIR" rev-parse --abbrev-ref '@{u}' 2>/dev/null || true)"
  if [[ -n "$UPSTREAM" ]]; then
    git -C "$REPO_DIR" pull --ff-only >"$PULL_LOG" 2>&1 || git -C "$REPO_DIR" pull >>"$PULL_LOG" 2>&1 || true
  fi
  git -C "$REPO_DIR" fetch origin >>"$PULL_LOG" 2>&1 || {
    SKIP_REASON="git fetch failed: $(tail -1 "$PULL_LOG" 2>/dev/null || echo unknown)"
  }
fi

if [[ -n "$SKIP_REASON" ]]; then
  python3 - "$RUN_DIR" "$REPO_DIR" "$RUN_ID" "$SKIP_REASON" <<'PY'
import json, sys
from datetime import datetime, timezone
run_dir, repo, run_id, reason = sys.argv[1:5]
state = {
    "runId": run_id,
    "repoPath": repo,
    "headSha": None,
    "skipped": True,
    "skipReason": reason,
    "phases": {},
    "summary": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
    "completedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
open(f"{run_dir}/audit-state.json", "w", encoding="utf-8").write(json.dumps(state, indent=2) + "\n")
print(reason)
PY
  exit 2
fi

HEAD_SHA="$(git -C "$REPO_DIR" rev-parse HEAD)"
log "HEAD=$HEAD_SHA run=$RUN_ID"

FINDINGS_JSON="$RUN_DIR/.findings.jsonl"
: > "$FINDINGS_JSON"

# Phase 1-3: pattern / secret SAST (local, last resort per policy)
PATTERN_SCAN="$TOOLKIT/scripts/pattern_scan.py"
if [[ -f "$PATTERN_SCAN" ]]; then
  python3 "$PATTERN_SCAN" "$REPO_DIR" >> "$FINDINGS_JSON" 2>>"$RUN_DIR/pattern-scan.log" || true
fi

# Phase 4-6: dependency audits by ecosystem
audit_npm() {
  local dir="$1"
  [[ -f "$dir/package.json" ]] || return 0
  (cd "$dir" && npm audit --json 2>/dev/null) | python3 - "$FINDINGS_JSON" "$REPO_NAME" <<'PY' || true
import json, sys
out, repo = sys.argv[1], sys.argv[2]
try:
    data = json.load(sys.stdin)
except Exception:
    sys.exit(0)
vulns = data.get("vulnerabilities") or {}
for name, v in vulns.items():
    if not isinstance(v, dict):
        continue
    sev = (v.get("severity") or "low").upper()
    if sev == "MODERATE":
        sev = "MEDIUM"
    if sev not in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        sev = "LOW"
    via = v.get("via") or []
    title = name
    for item in via:
        if isinstance(item, dict) and item.get("title"):
            title = item["title"]
            break
    rec = {
        "id": f"npm-{name}-{sev}",
        "severity": sev,
        "category": "dependency",
        "title": f"npm audit: {title}",
        "location": f"package.json ({name})",
        "tool": "npm-audit",
    }
    with open(out, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")
PY
}

audit_go() {
  local dir="$1"
  [[ -f "$dir/go.mod" ]] || return 0
  command -v govulncheck >/dev/null 2>&1 || return 0
  (cd "$dir" && govulncheck -json ./... 2>/dev/null) | python3 - "$FINDINGS_JSON" <<'PY' || true
import json, sys
out = sys.argv[1]
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        ev = json.loads(line)
    except json.JSONDecodeError:
        continue
    if ev.get("message") != "Your code is affected by":
        continue
    osv = ev.get("osv") or ""
    sev = "HIGH"
    finding = ev.get("finding") or {}
    trace = finding.get("trace") or []
    loc = trace[0].get("position", {}).get("filename", "go module") if trace else "go module"
    rec = {
        "id": f"govuln-{osv}",
        "severity": sev,
        "category": "dependency",
        "title": f"govulncheck: {osv}",
        "location": loc,
        "tool": "govulncheck",
    }
    with open(out, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")
PY
}

audit_npm "$REPO_DIR"
audit_go "$REPO_DIR"

# Monorepo: n8n root only (full audit too slow)
if [[ "$REPO_NAME" == "n8n" ]]; then
  audit_npm "$REPO_DIR"
fi

# Phase 7-9: materialize true positives (dedupe by id)
python3 - "$RUN_DIR" "$REPO_DIR" "$RUN_ID" "$HEAD_SHA" "$FINDINGS_JSON" <<'PY'
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

run_dir = Path(sys.argv[1])
repo = Path(sys.argv[2])
run_id = sys.argv[3]
head_sha = sys.argv[4]
findings_path = Path(sys.argv[5])
tp_dir = run_dir / "tp"
tp_dir.mkdir(parents=True, exist_ok=True)

# Exclude vendor/test noise for pattern findings
EXCLUDE = re.compile(
    r"(^|/)(vendor|node_modules|deps|testdata|test/fixtures|\.git|target/debug|target/release)(/|$)",
    re.I,
)
TEST_PATH = re.compile(r"(^|/)(test|tests|__tests__|spec|runtime-tests)(/|$)|\.test\.|\.spec\.|_test\.(go|rs)", re.I)

seen = set()
records = []
if findings_path.is_file():
    for line in findings_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            pass

for rec in records:
    loc = rec.get("location", "")
    if rec.get("tool") == "pattern-scan" and EXCLUDE.search(loc):
        continue
    if rec.get("tool") == "pattern-scan" and rec.get("category") == "secret" and TEST_PATH.search(loc):
        if rec.get("severity") in ("CRITICAL", "HIGH"):
            rec = {**rec, "severity": "LOW", "title": rec.get("title", "") + " (test fixture)"}
    fid = rec.get("id") or hashlib.sha256(json.dumps(rec, sort_keys=True).encode()).hexdigest()[:12]
    if fid in seen:
        continue
    seen.add(fid)
    slug = re.sub(r"[^a-zA-Z0-9_-]+", "-", fid)[:80].strip("-") or "finding"
    case_dir = tp_dir / slug
    n = 1
    while case_dir.exists():
        case_dir = tp_dir / f"{slug}-{n}"
        n += 1
    case_dir.mkdir(parents=True, exist_ok=True)
    meta = {
        "id": fid,
        "severity": rec.get("severity", "LOW"),
        "category": rec.get("category", "unknown"),
        "title": rec.get("title", fid),
        "location": loc,
        "tool": rec.get("tool", "unknown"),
        "headSha": head_sha,
    }
    (case_dir / "meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    report = [
        f"# {meta['title']}",
        "",
        f"- **Severity:** {meta['severity']}",
        f"- **Category:** {meta['category']}",
        f"- **Location:** `{meta['location']}`",
        f"- **Tool:** {meta['tool']}",
        f"- **Commit:** `{head_sha}`",
        "",
        "## Description",
        "",
        rec.get("description", "Automated finding from weekly security audit pipeline."),
        "",
    ]
    if rec.get("evidence"):
        report.extend(["## Evidence", "", "```", rec["evidence"][:2000], "```", ""])
    (case_dir / "report.md").write_text("\n".join(report), encoding="utf-8")

counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
for d in tp_dir.iterdir():
    meta_f = d / "meta.json"
    if meta_f.is_file():
        sev = json.loads(meta_f.read_text(encoding="utf-8")).get("severity", "LOW")
        if sev in counts:
            counts[sev] += 1

state = {
    "runId": run_id,
    "repoPath": str(repo),
    "headSha": head_sha,
    "skipped": False,
    "phases": {
        "0": {"name": "git-sync", "status": "ok"},
        "1": {"name": "pattern-sast", "status": "ok"},
        "4": {"name": "dependency-audit", "status": "ok"},
    },
    "summary": counts,
    "completedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
(run_dir / "audit-state.json").write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
print(json.dumps(counts))
PY

# Phase 10: post-run chain
bash "$TOOLKIT/scripts/cli/orchestrate_post_run.sh" "$RUN_DIR" "$REPO_DIR"
log "complete $RUN_DIR"
