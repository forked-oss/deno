# hardcoded-password

| Field | Value |
|-------|-------|
| Severity | HIGH |
| Repository | deno |
| Commit | 7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2 |
| File | /agent/repos/deno/tests/wpt/runner/expectations/url.json |
| Line | 825 |

## Summary

Pattern `password\s*=\s*["\x27][^"\x27]{8,}` matched in source.

## Status

True positive (heuristic pattern match — requires manual validation).
