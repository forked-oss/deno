# Application Security Review Findings

**Repository:** deno
**Commit:** `7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2`
**Branch:** `cursor/application-security-review-df00`
**Scan date:** 2026-06-03 (scheduled review)

Validated medium-or-higher findings with end-to-end attack paths.

## 1. [Medium] fetch() bypasses --deny-net IP deny rules via numeric hostname aliases

- **Location:** `ext/fetch/lib.rs`
- **Attacker:** Untrusted Deno script author or SSRF gadget inside a sandboxed script
- **Controlled input:** HTTP(S) URL host such as `2130706433` or `0x7f000001`
- **Attack path:** `op_fetch` calls `check_net_url` only; decimal/hex hosts parse as FQDNs so deny rules do not match. Hyper connects to loopback without `check_net_resolved`, unlike `Deno.connect`.
- **Impact:** Permission sandbox bypass enabling SSRF to localhost despite `--deny-net=127.0.0.1` or `127.0.0.0/8`.
- **Remediation:** After DNS resolution in fetch/WebSocket paths, call `check_net_resolved` on the resolved IP before connecting.

## 2. [Medium] WebSocket connections bypass --deny-net IP deny rules via numeric hostname aliases

- **Location:** `ext/websocket/lib.rs`
- **Attacker:** Untrusted Deno script author
- **Controlled input:** WebSocket URL host such as `2130706433` or `0x7f000001`
- **Attack path:** WebSocket permission check calls `check_net_url` only; async handshake resolves numeric alias to loopback with no `check_net_resolved`.
- **Impact:** Localhost SSRF despite deny-net policy via WebSocket API.
- **Remediation:** Apply `check_net_resolved` after hostname resolution in the WebSocket client path.
