# Application Security Review — Deno

**Commit:** `7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2`  
**Branch:** `cursor/application-security-review-1c80`  
**Scanned:** 2026-06-02

## Findings

### 1. [MEDIUM] `fetch()` bypasses `--deny-net` IP deny rules via numeric hostname aliases

| Field | Detail |
|-------|--------|
| **Location** | `ext/fetch/lib.rs` |
| **Attacker** | Untrusted Deno script author or SSRF gadget inside a sandboxed script |
| **Controlled input** | HTTP(S) URL host such as `2130706433` or `0x7f000001` |
| **Attack path** | `op_fetch` calls `check_net_url` only; decimal/hex hosts parse as FQDNs so deny rules do not match and Hyper connects to loopback without `check_net_resolved` |
| **Impact** | Permission sandbox bypass enabling SSRF to localhost despite `--deny-net=127.0.0.1` |

### 2. [MEDIUM] WebSocket connections bypass `--deny-net` IP deny rules via numeric hostname aliases

| Field | Detail |
|-------|--------|
| **Location** | `ext/websocket/lib.rs` |
| **Attacker** | Untrusted Deno script author |
| **Controlled input** | WebSocket URL host such as `2130706433` |
| **Attack path** | WebSocket permission check calls `check_net_url` only; handshake resolves numeric alias to loopback with no `check_net_resolved` |
| **Impact** | Localhost SSRF despite deny-net policy via WebSocket API |

### 3. [HIGH] `node:net` TCP bind/listen bypasses `--deny-net` via numeric hostname aliases

| Field | Detail |
|-------|--------|
| **Location** | `ext/node/ops/tcp_wrap.rs` |
| **Attacker** | Untrusted script using `node:net` with `--deny-net=127.0.0.1` |
| **Controlled input** | Bind/listen address string such as `2130706433` |
| **Attack path** | `bind_inner` calls `check_net` on the raw hostname, resolves to `127.0.0.1`, and binds without `check_net_resolved` (unlike `connect()` in the same file) |
| **Impact** | Full bypass of IP-based `--deny-net` for TCP listen on loopback/private addresses |

### 4. [MEDIUM] `Deno.openKv()` (remote) bypasses `--deny-net` via numeric hostname aliases

| Field | Detail |
|-------|--------|
| **Location** | `ext/kv/remote.rs` |
| **Attacker** | Untrusted script calling `Deno.openKv("https://…")` with deny-net on loopback |
| **Controlled input** | Remote KV database URL hostname |
| **Attack path** | `open()` calls `check_net_url` only; HTTP client resolves numeric alias to denied IP with no post-resolution check |
| **Impact** | SSRF to denied hosts through remote KV HTTP transport |

### 5. [MEDIUM] `node:net` Unix pipe `bind()` runs before `--deny-write` permission check

| Field | Detail |
|-------|--------|
| **Location** | `ext/node/ops/pipe_wrap.rs` |
| **Attacker** | Untrusted script using `node:net` IPC server with `--deny-write` on a path prefix |
| **Controlled input** | Unix domain socket path passed to `PipeWrap.bind()` |
| **Attack path** | `bind()` has no permission check and calls `uv_pipe_bind` immediately; `listen()` checks permissions afterward, so denied paths still get a socket inode created |
| **Impact** | Partial `--deny-write` bypass via socket file creation in denied locations |
