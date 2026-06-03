# Application Security Review — deno

**Scanned commit:** `7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2`
**Review date:** 2026-06-03

## Summary

**5** validated finding(s) at medium severity or above.

### 1. [MEDIUM] fetch() bypasses --deny-net IP deny rules via numeric hostname aliases

**Location:** `ext/fetch/lib.rs`

**Attacker:** Untrusted Deno script author or SSRF gadget inside a sandboxed script

**Controlled input:** HTTP(S) URL host such as `2130706433` or `0x7f000001`

**Attack path:** `op_fetch` calls `check_net_url` only; decimal or hex hosts parse as FQDNs so deny rules do not match and Hyper connects to loopback without `check_net_resolved` (unlike `Deno.connect`).

**Impact:** Permission sandbox bypass enabling SSRF to localhost despite `--deny-net=127.0.0.1` or `127.0.0.0/8`.

**Remediation:** Call `check_net_resolved` on the resolved socket address before opening outbound connections in fetch, WebSocket, KV, proxy, and Node compat bind paths.

### 2. [MEDIUM] WebSocket connections bypass --deny-net IP deny rules via numeric hostname aliases

**Location:** `ext/websocket/lib.rs`

**Attacker:** Untrusted Deno script author

**Controlled input:** WebSocket URL host such as `2130706433` or `0x7f000001`

**Attack path:** WebSocket permission check calls `check_net_url` only; async handshake resolves numeric alias to loopback with no `check_net_resolved`.

**Impact:** Localhost SSRF despite deny-net policy via WebSocket API.

**Remediation:** Add post-resolution `check_net_resolved` before the WebSocket handshake connects.

### 3. [MEDIUM] Deno.openKv() bypasses --deny-net via numeric hostname aliases

**Location:** `ext/kv/remote.rs`

**Attacker:** Untrusted script running under restrictive net policy (e.g. `--allow-net --deny-net=127.0.0.0/8`)

**Controlled input:** Remote KV database URL passed to `Deno.openKv()`

**Attack path:** `RemoteDbHandler::open` and `PermissionChecker::check_net_url` validate only the alias string; the HTTP client resolves and connects to loopback with no `check_net_resolved`.

**Impact:** Bypass IP-based deny rules to reach loopback/private services via remote KV traffic.

**Remediation:** Apply `check_net_resolved` after DNS resolution in the remote KV HTTP transport (same fix as `Deno.connect`).

### 4. [MEDIUM] node:net.listen()/bind() bypasses --deny-net via numeric hostname aliases

**Location:** `ext/node/ops/tcp_wrap.rs`

**Attacker:** Untrusted script using `node:net` under `--allow-net` with IP deny rules

**Controlled input:** Bind/listen address hostname (`bind`, `bindWithFlags`, `bind6`)

**Attack path:** `bind_inner`/`bind6` call `check_net` on the alias, then `to_socket_addrs()` resolves to `127.0.0.1` and `uv_tcp_bind` succeeds. `connect`/`connect6` in the same file already use `check_net_resolved`.

**Impact:** Bind/listen on denied loopback or private addresses despite `--deny-net`.

**Remediation:** Add `check_net_resolved` after `to_socket_addrs()` in bind paths; add regression tests mirroring `tests/specs/node/tcp_numeric_deny/` for listen.

### 5. [MEDIUM] Deno.createHttpClient() proxy config bypasses --deny-net via numeric hostname aliases

**Location:** `ext/fetch/lib.rs`

**Attacker:** Script that creates a custom HTTP client with a proxy via `Deno.createHttpClient`

**Controlled input:** `proxy.url` (HTTP) or proxy hostname/port (TCP) in `CreateHttpClientArgs`

**Attack path:** `op_fetch_custom_client` checks `check_net_url` / `check_net` on the alias only; proxy connections later use resolved addresses without `check_net_resolved`.

**Impact:** Proxy tunnel to denied destinations (loopback, metadata endpoints); extends numeric-alias bypass to custom fetch clients and KV transport.

**Remediation:** Resolve proxy targets and run `check_net_resolved` before storing the client configuration.
