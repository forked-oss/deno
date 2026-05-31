# Weekly multi-repo security audit toolkit

Non-interactive runner used by the Cursor weekly security audit automation.

## Usage

From any machine with `/agent/repos/*` checked out:

```bash
export TOOLKIT=/path/to/deno/scripts/security-audit
export REPOS_ROOT=/agent/repos
bash "$TOOLKIT/run_weekly_multi_repo.sh"
```

Per-repo audit:

```bash
bash "$TOOLKIT/scripts/cli/run_repo_audit.sh" /agent/repos/deno
bash "$TOOLKIT/scripts/cli/orchestrate_post_run.sh" /agent/repos/deno/.audit/<runId> /agent/repos/deno
python3 "$TOOLKIT/scripts/validate_phase_output.py" all /agent/repos/deno/.audit/<runId>
```

## Notes

- Full `/audit` phases 0–10 are approximated: git sync, ripgrep heuristics, `npm audit` / `govulncheck` where applicable.
- Findings under `<repo>/.audit/<runId>/tp/` are heuristic; triage CRITICAL/HIGH before acting.
- Weekly digest: `/tmp/weekly-audit-digest-YYYY-MM-DD.md`
