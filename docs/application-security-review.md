# Application Security Review — deno

**Scanned commit:** `7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2`
**Review date:** 2026-06-11 (PST)

Validated medium, high, and critical findings with end-to-end attack paths.

## [MEDIUM] fetch() bypasses --deny-net IP deny rules via numeric hostname aliases

- **Location:** `ext/fetch/lib.rs`
- **Attacker:** Untrusted Deno script author
- **Controlled input:** HTTP(S) URL host such as 2130706433
- **Attack path:** op_fetch calls check_net_url only without check_net_resolved after DNS
- **Impact:** SSRF to localhost despite --deny-net policy

## [MEDIUM] WebSocket connections bypass --deny-net via numeric hostname aliases

- **Location:** `ext/websocket/lib.rs`
- **Attacker:** Untrusted Deno script author
- **Controlled input:** WebSocket URL host such as 2130706433
- **Attack path:** Permission check uses check_net_url only; handshake resolves to loopback
- **Impact:** Localhost SSRF despite deny-net

## [MEDIUM] Deno.openKv() bypasses --deny-net via numeric hostname aliases [NEW]

- **Location:** `ext/kv/remote.rs`
- **Attacker:** Untrusted script with --allow-net and --deny-net
- **Controlled input:** Remote KV URL such as https://2130706433:443
- **Attack path:** open() checks check_net_url only; HTTP client lacks check_net_resolved
- **Impact:** Sandbox bypass enabling SSRF to denied addresses

## [MEDIUM] node:net listen/bind bypasses --deny-net via numeric hostname aliases [NEW]

- **Location:** `ext/node/ops/tcp_wrap.rs`
- **Attacker:** Untrusted script using node:net listen
- **Controlled input:** Bind hostname such as 2130706433
- **Attack path:** bind_inner lacks check_net_resolved unlike connect path
- **Impact:** Bind/listen on denied addresses such as loopback

## [MEDIUM] tls.getCACertificates() reads NODE_EXTRA_CA_CERTS without --allow-read [NEW]

- **Location:** `ext/node/ops/tls.rs`
- **Attacker:** Untrusted script with --allow-sys=ca and --allow-env=NODE_EXTRA_CA_CERTS
- **Controlled input:** NODE_EXTRA_CA_CERTS path
- **Attack path:** parse_extra_ca_certs reads file without PermissionsContainer check_open
- **Impact:** Read sandbox bypass for PEM file contents
