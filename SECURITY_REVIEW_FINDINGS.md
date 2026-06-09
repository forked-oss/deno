# Application Security Review Findings

Scanned commit: `7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2`

## Medium: fetch() bypasses --deny-net IP deny rules via numeric hostname aliases

- **Location:** `ext/fetch/lib.rs`
- **Attacker:** Untrusted Deno script author or SSRF gadget inside a sandboxed script
- **Controlled input:** HTTP(S) URL host such as `2130706433` or `0x7f000001`
- **Attack path:** `op_fetch` calls `check_net_url` only; decimal or hex hosts parse as FQDNs so deny rules do not match and Hyper connects to loopback without `check_net_resolved` unlike `Deno.connect`
- **Impact:** Permission sandbox bypass enabling SSRF to localhost despite `--deny-net=127.0.0.1` or `127.0.0.0/8`
- **Remediation:** Add `check_net_resolved` after DNS resolution in fetch and related URL-based network APIs

## Medium: WebSocket connections bypass --deny-net IP deny rules via numeric hostname aliases

- **Location:** `ext/websocket/lib.rs`
- **Attacker:** Untrusted Deno script author
- **Controlled input:** WebSocket URL host such as `2130706433` or `0x7f000001`
- **Attack path:** WebSocket permission check calls `check_net_url` only; async handshake resolves numeric alias to loopback with no `check_net_resolved`
- **Impact:** Localhost SSRF despite deny-net policy via WebSocket API
- **Remediation:** Add `check_net_resolved` after resolution in WebSocket connect path

## Medium: node:net TCP bind/listen bypasses --deny-net via numeric hostname aliases

- **Location:** `ext/node/ops/tcp_wrap.rs`
- **Attacker:** Untrusted Deno script author running with `--allow-net` and `--deny-net`
- **Controlled input:** Bind address such as `2130706433` passed to `node:net.listen()`
- **Attack path:** `bind_inner` and `bind6` call `check_net` on the hostname string, then resolve and bind without `check_net_resolved`; `node:net.connect()` and native `Deno.listen()` already perform post-resolution deny checks
- **Impact:** Bind a TCP listener on a denied loopback address, exposing a local service that `--deny-net` was meant to block
- **Remediation:** Add `check_net_resolved` after `to_socket_addrs()` in `bind_inner` and `bind6`

## Medium: --allow-run bypass via symlink in allowed directory

- **Location:** `ext/process/lib.rs`
- **Attacker:** Untrusted script with `--allow-run` scoped to a writable directory
- **Controlled input:** Symlink path inside the allowed run directory pointing to a binary outside the scope
- **Attack path:** `check_run_permission` validates the unresolved path via `PathQueryDescriptor::new_known_absolute` without canonicalizing symlinks; the kernel follows the symlink at exec time; read/write checks canonicalize paths before enforcement
- **Impact:** Execute arbitrary binaries outside the allowed run scope by placing a symlink inside an allowed directory
- **Remediation:** Canonicalize the executable path before `check_run_permission`, mirroring `check_open` behavior
