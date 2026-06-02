# Application Security Review — deno

**Scanned commit:** `7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2`
**Review date:** 2026-06-02

## Summary

**5** validated finding(s) at medium severity or above.

### 1. [MEDIUM] fetch() bypasses --deny-net IP deny rules via numeric hostname aliases

**Location:** `ext/fetch/lib.rs`

**Attacker:** Untrusted Deno script author or SSRF gadget inside a sandboxed script

**Controlled input:** HTTP(S) URL host such as 2130706433 or 0x7f000001

**Attack path:** op_fetch calls check_net_url only; decimal or hex hosts parse as FQDNs so deny rules do not match and Hyper connects to loopback without check_net_resolved unlike Deno.connect

**Impact:** Permission sandbox bypass enabling SSRF to localhost despite --deny-net=127.0.0.1 or 127.0.0.0/8

**Remediation:** Apply input validation and authorization at the trust boundary; use parameterized APIs and post-resolution permission checks where applicable.

### 2. [MEDIUM] WebSocket connections bypass --deny-net IP deny rules via numeric hostname aliases

**Location:** `ext/websocket/lib.rs`

**Attacker:** Untrusted Deno script author

**Controlled input:** WebSocket URL host such as 2130706433 or 0x7f000001

**Attack path:** WebSocket permission check calls check_net_url only; async handshake resolves numeric alias to loopback with no check_net_resolved

**Impact:** Localhost SSRF despite deny-net policy via WebSocket API

**Remediation:** Apply input validation and authorization at the trust boundary; use parameterized APIs and post-resolution permission checks where applicable.

### 3. [MEDIUM] Remote Deno.openKv bypasses --deny-net IP deny rules via numeric hostname aliases

**Location:** `ext/kv/remote.rs`

**Attacker:** Untrusted Deno script author with partial net permissions

**Controlled input:** Remote KV database URL hostname such as 2130706433

**Attack path:** openKv calls check_net_url only; numeric alias resolves to loopback with no check_net_resolved unlike Deno.connect

**Impact:** SSRF to localhost despite --deny-net=127.0.0.1 via Deno.openKv

**Remediation:** Apply input validation and authorization at the trust boundary; use parameterized APIs and post-resolution permission checks where applicable.

### 4. [MEDIUM] Node net.Server.listen bypasses --deny-net IP deny rules via numeric hostname aliases

**Location:** `ext/node/ops/tcp_wrap.rs`

**Attacker:** Untrusted script using Node compat with partial net permissions

**Controlled input:** Bind address string such as 2130706433 passed to server.listen

**Attack path:** bind_inner calls check_net before resolution but never check_net_resolved after to_socket_addrs maps alias to denied loopback

**Impact:** Bind listener on denied loopback interface despite --deny-net=127.0.0.1

**Remediation:** Apply input validation and authorization at the trust boundary; use parameterized APIs and post-resolution permission checks where applicable.

### 5. [MEDIUM] BYONM node_modules paths skip read permission checks enabling symlink read bypass

**Location:** `cli/lib/npm/permission_checker.rs`

**Attacker:** Untrusted script using Node require in BYONM project

**Controlled input:** Module path under node_modules segment including symlink to denied file

**Attack path:** Byonm mode skips check_open for any path containing node_modules; require reads through symlink without canonicalization

**Impact:** Read files outside granted read allow-list when node_modules symlink bridge exists

**Remediation:** Apply input validation and authorization at the trust boundary; use parameterized APIs and post-resolution permission checks where applicable.
