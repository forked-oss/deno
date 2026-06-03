# Application Security Review — deno

**Scan date:** 2026-06-02 (Pacific)
**Commit:** `7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2`
**Branch:** `cursor/application-security-review-126f`

Validated medium, high, and critical findings with end-to-end attack paths.
This document is for maintainer tracking; follow each project's security disclosure process before public discussion.

## 1. [MEDIUM] fetch() bypasses --deny-net IP deny rules via numeric hostname aliases

- **Location:** `ext/fetch/lib.rs`
- **Impact:** Permission sandbox bypass enabling SSRF to localhost despite deny-net policy

## 2. [MEDIUM] WebSocket connections bypass --deny-net IP deny rules via numeric hostname aliases

- **Location:** `ext/websocket/lib.rs`
- **Impact:** Localhost SSRF despite deny-net policy via WebSocket API

## Remediation priorities

Address high-severity items first. Each finding should be verified on the scanned commit before patch design.
