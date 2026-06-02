# Application Security Review — deno

**Scanned commit:** `7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2`  
**Review date:** 2026-06-02 (scheduled cron)  
**Branch:** `cursor/application-security-review-1987`

## Summary

This review documents **2** validated finding(s) at medium severity or above.

## 1. [MEDIUM] fetch() bypasses --deny-net IP deny rules via numeric hostname aliases

**Location:** `ext/fetch/lib.rs`

**Attacker:** Untrusted Deno script author

**Controlled input:** HTTP(S) URL host such as 2130706433

**Attack path:** op_fetch calls check_net_url only; numeric hosts skip deny rules unlike Deno.connect

**Impact:** SSRF to loopback despite --deny-net


## 2. [MEDIUM] WebSocket connections bypass --deny-net IP deny rules via numeric hostname aliases

**Location:** `ext/websocket/lib.rs`

**Attacker:** Untrusted Deno script author

**Controlled input:** WebSocket URL with numeric host

**Attack path:** WebSocket permission check uses check_net_url only without check_net_resolved

**Impact:** Localhost SSRF via WebSocket API

