# Application Security Review — deno

**Scanned commit:** `7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2`  
**Review date:** 2026-06-02 (scheduled cron)  
**Branch:** `cursor/application-security-review-0a64`

## Summary

This review documents **2** validated finding(s) at medium severity or above.

## 1. [MEDIUM] fetch() bypasses --deny-net IP deny rules via numeric hostname aliases

**Location:** `ext/fetch/lib.rs`

**Attacker:** Untrusted Deno script author or SSRF gadget inside a sandboxed script

**Controlled input:** HTTP(S) URL host such as 2130706433 or 0x7f000001

**Attack path:** op_fetch calls check_net_url only; decimal or hex hosts parse as FQDNs so deny rules do not match and Hyper connects to loopback without check_net_resolved

**Impact:** Permission sandbox bypass enabling SSRF to localhost despite --deny-net

**Remediation:** Resolve and validate numeric IP host forms with check_net_resolved before connect

## 2. [MEDIUM] WebSocket connections bypass --deny-net IP deny rules via numeric hostname aliases

**Location:** `ext/websocket/lib.rs`

**Attacker:** Untrusted Deno script author

**Controlled input:** WebSocket URL host such as 2130706433 or 0x7f000001

**Attack path:** WebSocket permission check calls check_net_url only; handshake resolves numeric alias to loopback with no check_net_resolved

**Impact:** Localhost SSRF despite deny-net policy via WebSocket API

**Remediation:** Apply post-resolution deny-net checks to WebSocket destinations
