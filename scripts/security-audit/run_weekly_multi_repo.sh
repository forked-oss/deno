#!/usr/bin/env bash
# Weekly multi-repo security audit orchestrator
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOLKIT="${TOOLKIT:-$SCRIPT_DIR}"
DATE="${AUDIT_DATE:-$(date -u +%Y-%m-%d)}"
RUN_ID="run-$(date -u +%Y-%m-%dT%H%M%SZ)"
DIGEST="/tmp/weekly-audit-digest-${DATE}.md"
REPOS_ROOT="${REPOS_ROOT:-/agent/repos}"

chmod +x "$TOOLKIT"/scripts/cli/*.sh 2>/dev/null || true
chmod +x "$TOOLKIT"/scripts/*.py 2>/dev/null || true

mapfile -t REPOS < <(find "$REPOS_ROOT" -mindepth 1 -maxdepth 1 -type d | sort)

declare -a ROWS=()
declare -a SKIPPED=()
declare -a NEW_CRITICAL_HIGH=()

# Prior digest for net-new comparison
PRIOR_DIGEST=""
for f in $(ls -t /tmp/weekly-audit-digest-*.md 2>/dev/null); do
  [[ "$f" == "$DIGEST" ]] && continue
  PRIOR_DIGEST="$f"
  break
done

prior_ids=()
if [[ -n "$PRIOR_DIGEST" && -f "$PRIOR_DIGEST" ]]; then
  prior_ids=($(grep -oE 'tp/[^/]+' "$PRIOR_DIGEST" 2>/dev/null || true))
fi

for repo in "${REPOS[@]}"; do
  name="$(basename "$repo")"
  echo "========== $name =========="
  set +e
  bash "$TOOLKIT/scripts/cli/run_repo_audit.sh" "$repo" "$RUN_ID"
  rc=$?
  set -e

  run_dir="$repo/.audit/$RUN_ID"
  if [[ ! -f "$run_dir/audit-state.json" ]]; then
    SKIPPED+=("| $name | — | — | — | — | — | git/audit failure |")
    continue
  fi

  read -r head c h m l skipped skip_reason < <(python3 - "$run_dir" <<'PY'
import json, sys
from pathlib import Path
state = json.loads(Path(sys.argv[1]).joinpath("audit-state.json").read_text())
s = state.get("summary", {})
sha = state.get("headSha") or "—"
print(
    sha[:12] if sha != "—" else sha,
    s.get("CRITICAL", 0),
    s.get("HIGH", 0),
    s.get("MEDIUM", 0),
    s.get("LOW", 0),
    "1" if state.get("skipped") else "0",
    state.get("skipReason", ""),
)
PY
)

  if [[ "$skipped" == "1" ]]; then
    SKIPPED+=("| $name | — | — | — | — | — | ${skip_reason:-skipped} |")
    continue
  fi

  ROWS+=("| $name | \`${head}\` | $c | $h | $m | $l | \`$run_dir\` |")

  # Collect CRITICAL/HIGH for net-new (simplified: compare counts + titles)
  while IFS= read -r title; do
    [[ -z "$title" ]] && continue
    if [[ "$title" == CRITICAL:* ]] || [[ "$title" == HIGH:* ]]; then
      id="${title#*:}"
      found=0
      for pid in "${prior_ids[@]:-}"; do
        [[ "$pid" == *"$id"* ]] && found=1 && break
      done
      if [[ $found -eq 0 ]]; then
        NEW_CRITICAL_HIGH+=("- **$name** ($title)")
      fi
    fi
  done < <(python3 - "$run_dir" <<'PY'
import json
from pathlib import Path
import sys
tp = Path(sys.argv[1]) / "tp"
for d in sorted(tp.iterdir()) if tp.is_dir() else []:
    m = d / "meta.json"
    if not m.is_file():
        continue
    meta = json.loads(m.read_text())
    if meta.get("severity") in ("CRITICAL", "HIGH"):
        print(f"{meta['severity']}:{meta.get('id', d.name)} — {meta.get('title', '')}")
PY
)
done

{
  echo "# Weekly Security Audit Digest — ${DATE}"
  echo ""
  echo "| Repo | Commit | C | H | M | L | Run Dir |"
  echo "|------|--------|---|---|---|---|---------|"
  for row in "${ROWS[@]}"; do echo "$row"; done
  echo ""
  echo "## New Findings This Week"
  if [[ ${#NEW_CRITICAL_HIGH[@]} -eq 0 ]]; then
    if [[ -z "$PRIOR_DIGEST" ]]; then
      echo "_No prior digest; all CRITICAL/HIGH findings are baseline for this run._"
    else
      echo "_No net-new CRITICAL/HIGH findings vs prior digest (\`$(basename "$PRIOR_DIGEST")\`)._"
    fi
  else
    for item in "${NEW_CRITICAL_HIGH[@]}"; do echo "$item"; done
  fi
  echo ""
  echo "## Skipped Repos"
  if [[ ${#SKIPPED[@]} -eq 0 ]]; then
    echo "_None._"
  else
    echo "| Repo | Commit | C | H | M | L | Run Dir | Reason |"
    echo "|------|--------|---|---|---|---|---------|--------|"
    for row in "${SKIPPED[@]}"; do echo "$row"; done
  fi
  echo ""
  echo "---"
  echo "_Run ID: \`${RUN_ID}\` | Toolkit: \`${TOOLKIT}\` | Prior: \`${PRIOR_DIGEST:-none}\`_"
} > "$DIGEST"

echo "Wrote $DIGEST"
cat "$DIGEST"
