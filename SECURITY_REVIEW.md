# Application Security Review

Commit: `7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2`

## New Finding (2026-06-27)

### SQLite ATTACH bypass on writable file-backed databases (High)

- **Location:** `ext/node_sqlite/database.rs`
- **Attacker:** Sandboxed Deno script using `node:sqlite` under scoped read/write permissions without full filesystem access
- **Controlled input:** `db.limits.attach` value and `ATTACH DATABASE` target path
- **Attack path:** For writable file-backed databases, `open_db()` sets only `SQLITE_LIMIT_ATTACHED` when attach is disabled, but omits `SQLITE_DBCONFIG_ENABLE_ATTACH_WRITE` (unlike in-memory and read-only paths). The `attach` setter calls `set_limit_value()` with no permission re-check, so a restricted script can raise the attach limit and use `ATTACH` to read or write paths outside the permission sandbox.
- **Impact:** Arbitrary file read and write outside Deno's filesystem permission model via SQLite attach
- **Remediation:** Apply `SQLITE_DBCONFIG_ENABLE_ATTACH_WRITE = false` for writable restricted databases and reject `limits.attach` changes when attach is disabled
