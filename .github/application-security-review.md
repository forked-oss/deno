# Application Security Review

**Branch:** `cursor/application-security-review-1c73`  
**Commit:** `7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2`  
**Scanned:** 2026-05-31T18:32:57-07:00 (America/Los_Angeles)

## Findings

### Medium: `fetch()` bypasses `--deny-net` IP deny rules via numeric hostname aliases

| Field | Detail |
|-------|--------|
| **Location** | `ext/fetch/lib.rs` |
| **Attacker** | Untrusted Deno script (or SSRF gadget inside a sandboxed script) |
| **Controlled input** | HTTP(S) URL host (e.g. `2130706433`, `0x7f000001`) |
| **Attack path** | `op_fetch` calls `check_net_url()` only. Decimal/hex hosts parse as FQDNs, not `127.0.0.1`, so deny rules do not match. Hyper resolves the alias to loopback with no `check_net_resolved()` (unlike `Deno.connect()`). |
| **Impact** | Permission sandbox bypass → SSRF to localhost despite `--deny-net=127.0.0.1` or `127.0.0.0/8`. |
| **Remediation** | After DNS resolution in the fetch HTTP client path, call `PermissionsContainer::check_net_resolved()` on the resolved IP (mirror `ext/net/ops.rs` connect flow). Add spec tests under `tests/specs/permission/` for `fetch()` and `WebSocket`. |

### Medium: WebSocket connections bypass `--deny-net` IP deny rules via numeric hostname aliases

| Field | Detail |
|-------|--------|
| **Location** | `ext/websocket/lib.rs` |
| **Attacker** | Untrusted Deno script |
| **Controlled input** | WebSocket URL host (`2130706433`, `0x7f000001`, etc.) |
| **Attack path** | `op_ws_check_permission_and_cancel_handle` calls only `check_net_url()`. Async handshake connects to loopback via OS resolver without `check_net_resolved()`. |
| **Impact** | Same as fetch finding — localhost SSRF despite deny-net policy. |
| **Remediation** | Call `check_net_resolved()` after resolving the WebSocket target address, consistent with `Deno.connect()`. |
