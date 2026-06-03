# Application Security Review

Repository: **deno**
Scanned commit: `7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2`
Branch: `cursor/application-security-review-6a2c`

Validated medium-or-higher findings with end-to-end attack paths.

## 1. [MEDIUM] fetch() bypasses --deny-net IP deny rules via numeric hostname aliases

- **Location:** `ext/fetch/lib.rs`
- **Attacker:** Untrusted Deno script author or SSRF gadget inside a sandboxed script
- **Controlled input:** HTTP(S) URL host such as 2130706433 or 0x7f000001
- **Attack path:** op_fetch calls check_net_url only; decimal or hex hosts parse as FQDNs so deny rules do not match and Hyper connects to loopback without check_net_resolved unlike Deno.connect
- **Impact:** Permission sandbox bypass enabling SSRF to localhost despite --deny-net=127.0.0.1 or 127.0.0.0/8
- **Remediation:** Apply check_net_resolved after DNS resolution for fetch(), matching Deno.connect behavior.

## 2. [MEDIUM] WebSocket connections bypass --deny-net IP deny rules via numeric hostname aliases

- **Location:** `ext/websocket/lib.rs`
- **Attacker:** Untrusted Deno script author
- **Controlled input:** WebSocket URL host such as 2130706433 or 0x7f000001
- **Attack path:** WebSocket permission check calls check_net_url only; async handshake resolves numeric alias to loopback with no check_net_resolved
- **Impact:** Localhost SSRF despite deny-net policy via WebSocket API
- **Remediation:** Resolve WebSocket host and enforce check_net_resolved before connecting.
