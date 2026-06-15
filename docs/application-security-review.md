# Application Security Review — deno

**Scanned commit:** `7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2`
**Review date:** 2026-06-14 (PST)

Validated medium, high, and critical findings with end-to-end attack paths.
This document is for maintainer triage; follow each project's security disclosure process before public discussion.

## 1. [MEDIUM] fetch() bypasses --deny-net IP deny rules via numeric hostname aliases

- **Location:** `ext/fetch/lib.rs`
- **Attacker:** Untrusted Deno script author or SSRF gadget inside a sandboxed script
- **Controlled input:** HTTP(S) URL host such as `2130706433` or `0x7f000001`
- **Attack path:** `op_fetch` calls `check_net_url` only; decimal or hex hosts parse as FQDNs so deny rules do not match and Hyper connects to loopback without `check_net_resolved` unlike `Deno.connect`
- **Impact:** Permission sandbox bypass enabling SSRF to localhost despite `--deny-net=127.0.0.1` or `127.0.0.0/8`

## 2. [MEDIUM] WebSocket connections bypass --deny-net IP deny rules via numeric hostname aliases

- **Location:** `ext/websocket/lib.rs`
- **Attacker:** Untrusted Deno script author
- **Controlled input:** WebSocket URL host such as `2130706433` or `0x7f000001`
- **Attack path:** WebSocket permission check calls `check_net_url` only; async handshake resolves numeric alias to loopback with no `check_net_resolved`
- **Impact:** Localhost SSRF despite deny-net policy via WebSocket API

## 3. [MEDIUM] Deno.resolveDns() bypasses --deny-net for queried hostname

- **Location:** `ext/net/ops.rs`
- **Attacker:** Untrusted Deno script author running under hostname-based `--deny-net` rules
- **Controlled input:** `query` hostname passed to `Deno.resolveDns()`
- **Attack path:** `op_dns_resolve` checks permissions only against DNS name-server IPs, never against the queried hostname; attacker resolves a denied hostname and connects directly to the returned IP address
- **Impact:** Complete bypass of hostname-based `--deny-net` rules and disclosure of protected internal host addresses

## 4. [MEDIUM] node:net.listen() bypasses --deny-net IP deny rules via numeric hostname aliases

- **Location:** `ext/node/ops/tcp_wrap.rs`
- **Attacker:** Untrusted Deno or Node-compat script running with `--allow-net` and hostname or IP-based `--deny-net` rules
- **Controlled input:** Bind hostname passed to `server.listen(port, host)` such as `2130706433` or `0x7f000001`
- **Attack path:** `bind_inner` and `bind6` call `check_net` on the alias only; the OS resolver maps numeric aliases to `127.0.0.1` but no `check_net_resolved` runs before `uv_tcp_bind` unlike `node:net.connect`, `node:dgram`, and `Deno.listen`
- **Impact:** Permission sandbox bypass enabling TCP listeners on denied loopback addresses for local backdoors or pivoting to localhost-only services

