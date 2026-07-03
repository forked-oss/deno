# Application Security Review — Deno

**Scan commit:** `7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2`  
**Review date:** 2026-07-02 (PST)

## New in this review

### [MEDIUM] Deno.Command and child_process custom env bypass --deny-env

- **Location:** `ext/process/lib.rs`
- **Attacker:** Untrusted script with `--allow-run` under `--deny-env` or partial `--allow-env`
- **Input:** `env` option on `Deno.Command` / `child_process.spawn`
- **Path:** `compute_run_env` merges `arg_envs` without `check_env`, unlike `op_set_env`
- **Impact:** Inject denied env vars into child processes (e.g. `NODE_OPTIONS`)
- **Remediation:** Call `check_env` for each key in spawn `env` before `compute_run_env`

## Previously reported (active)

| Severity | Location | Title |
|----------|----------|-------|
| medium | ext/fetch/lib.rs | fetch() bypasses --deny-net via numeric hostname aliases |
| medium | ext/websocket/lib.rs | WebSocket bypasses --deny-net via numeric hostname aliases |
| medium | ext/net/ops.rs | Deno.resolveDns() bypasses --deny-net |
| medium | ext/node/ops/tcp_wrap.rs | node:net.listen() bypasses --deny-net via numeric aliases |
| high | ext/node/ops/tcp_wrap.rs | IPC-adopted socket fds bypass --deny-net |
| medium | ext/node/ops/require.rs | require stat() skips --allow-read for node_modules paths |
| medium | ext/node/ops/pipe_wrap.rs | Unix pipe bind() bypasses permission checks |
| high | ext/node/ops/inspector.rs | node:inspector.open() bypasses --deny-sys=inspector |
| medium | ext/node/ops/tls.rs | getCACertificates reads NODE_EXTRA_CA_CERTS without --allow-read |
| high | cli/lib/npm/permission_checker.rs | BYONM node_modules .. traversal read bypass |
| medium | ext/node/ops/dns.rs | node:dns.lookup contacts resolvers without --deny-net |
| medium | ext/telemetry/lib.rs | OTLP exporter bypasses --deny-net |
| high | libs/node_shim/lib.rs | child_process spawns Deno children with implicit -A |
| high | ext/fetch/proxy.rs | Environment HTTP proxy bypasses --deny-net |
| high | ext/node_sqlite/database.rs | SQLite ATTACH bypass on writable databases |
| high | ext/node/lib.rs | loadEnvFile mutates OS env without --allow-env |
| high | ext/node/polyfills/internal/child_process.ts | shell:true redirections bypass permissions |
| medium | ext/node_sqlite/database.rs | loadExtension without --allow-read |
