# Application Security Review Findings

**Scanned commit:** `7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2`
**Review date:** 2026-06-01 (scheduled automation)

Validated medium, high, and critical issues with end-to-end attack paths.

## fetch() bypasses --deny-net IP deny rules via numeric hostname aliases

- **Severity:** medium
- **Location:** `ext/fetch/lib.rs`
- **Attacker:** Untrusted Deno script
- **Controlled input:** URL host 2130706433 or 0x7f000001
- **Attack path:** check_net_url only; no check_net_resolved
- **Impact:** SSRF to localhost despite deny-net

## WebSocket connections bypass --deny-net IP deny rules via numeric hostname aliases

- **Severity:** medium
- **Location:** `ext/websocket/lib.rs`
- **Attacker:** Untrusted Deno script
- **Controlled input:** WebSocket URL numeric host
- **Attack path:** Same as fetch path
- **Impact:** Localhost SSRF via WebSocket

## node:net listen bypasses --deny-net IP deny rules via numeric hostname aliases **[NEW THIS SCAN]**

- **Severity:** medium
- **Location:** `ext/node/ops/tcp_wrap.rs`
- **Attacker:** Untrusted Deno script with node compat
- **Controlled input:** Bind address numeric alias
- **Attack path:** bind_inner lacks check_net_resolved
- **Impact:** Listeners on denied addresses

## op_require_stat skips --deny-read for paths ending in node_modules **[NEW THIS SCAN]**

- **Severity:** medium
- **Location:** `ext/node/ops/require.rs`
- **Attacker:** Untrusted Deno script with --deny-read
- **Controlled input:** Path ending in node_modules
- **Attack path:** Skips ensure_read_permission
- **Impact:** Filesystem existence oracle

