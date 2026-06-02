# Application Security Review — deno

Scanned commit: `7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2`
Detected: 2026-06-02T04:00:00-07:00

Validated medium, high, and critical findings with end-to-end attack paths.

## 1. [MEDIUM] fetch() bypasses --deny-net IP deny rules via numeric hostname aliases

**Location:** `ext/fetch/lib.rs`

**Attacker:** Untrusted Deno script author or SSRF gadget inside a sandboxed script

**Controlled input:** HTTP(S) URL host such as 2130706433 or 0x7f000001

**Attack path:** op_fetch calls check_net_url only; decimal or hex hosts parse as FQDNs so deny rules do not match and Hyper connects to loopback without check_net_resolved unlike Deno.connect

**Impact:** Permission sandbox bypass enabling SSRF to localhost despite --deny-net=127.0.0.1 or 127.0.0.0/8

## 2. [MEDIUM] WebSocket connections bypass --deny-net IP deny rules via numeric hostname aliases

**Location:** `ext/websocket/lib.rs`

**Attacker:** Untrusted Deno script author

**Controlled input:** WebSocket URL host such as 2130706433 or 0x7f000001

**Attack path:** WebSocket permission check calls check_net_url only; async handshake resolves numeric alias to loopback with no check_net_resolved

**Impact:** Localhost SSRF despite deny-net policy via WebSocket API

## 3. [MEDIUM] Deno.openKv() remote backend bypasses --deny-net IP deny rules via numeric hostname aliases

**Location:** `ext/kv/remote.rs`

**Attacker:** Untrusted Deno script author running with restricted --deny-net

**Controlled input:** Remote KV database URL with numeric hostname alias such as 2130706433 or 0x7f000001

**Attack path:** open checks check_net_url only without post-resolution check_net_resolved before HTTP transport connects via fetch client stack

**Impact:** Permission sandbox bypass enabling SSRF to localhost despite --deny-net IP literal rules

## 4. [MEDIUM] node:net bind/listen bypasses --deny-net IP deny rules via numeric hostname aliases

**Location:** `ext/node/ops/tcp_wrap.rs`

**Attacker:** Untrusted Deno script author using node:net compatibility layer

**Controlled input:** Bind address such as 2130706433 with --deny-net=127.0.0.1

**Attack path:** bind_inner calls check_net on hostname string only; to_socket_addrs resolves numeric alias to loopback and uv_tcp_bind succeeds without check_net_resolved unlike connect path

**Impact:** Permission sandbox bypass allowing loopback bind when deny-net blocks 127.0.0.1
