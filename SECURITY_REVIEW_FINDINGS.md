# Application Security Review Findings

Commit scanned: `7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2`

## 1. Medium: fetch() bypasses --deny-net IP deny rules via numeric hostname aliases

- Severity: Medium
- Primary location: `ext/fetch/lib.rs`
- Attacker: Untrusted Deno script author or SSRF gadget inside a sandboxed script
- Controlled input: HTTP(S) URL host such as `2130706433` or `0x7f000001`
- Attack path: `op_fetch` calls `check_net_url` only; decimal or hex hosts parse as FQDNs so deny rules do not match and Hyper connects to loopback without `check_net_resolved`, unlike `Deno.connect`
- Impact: Permission sandbox bypass enabling SSRF to localhost despite `--deny-net=127.0.0.1` or `127.0.0.0/8`
- Remediation: Apply `check_net_resolved` (or equivalent) after DNS/connect resolution for fetch, matching connect/TCP paths

## 2. Medium: WebSocket connections bypass --deny-net IP deny rules via numeric hostname aliases

- Severity: Medium
- Primary location: `ext/websocket/lib.rs`
- Attacker: Untrusted Deno script author
- Controlled input: WebSocket URL host such as `2130706433` or `0x7f000001`
- Attack path: WebSocket permission check calls `check_net_url` only; async handshake resolves numeric alias to loopback with no `check_net_resolved`
- Impact: Localhost SSRF despite deny-net policy via WebSocket API
- Remediation: Re-check resolved peer addresses against deny-net after handshake resolution

## 3. Medium: BYONM require() bypasses --allow-read via symlinks under node_modules

- Severity: Medium
- Primary location: `cli/lib/npm/permission_checker.rs`
- Attacker: Untrusted script or trojaned npm dependency running under Deno with restrictive `--allow-read` and BYONM `node_modules` layout
- Controlled input: Symlink under `node_modules` passed to `require()` / `createRequire()`
- Attack path: In `NpmRegistryReadPermissionCheckerMode::Byonm`, any path containing a `node_modules` component skips `check_open`; `op_require_read_file` then reads through symlinks without the canonicalization and registry bounds enforced in Global/Local modes
- Impact: Arbitrary host file read outside the read permission sandbox (for example `/etc/passwd` via `node_modules/@evil/leak` → symlink)
- Remediation: Canonicalize and bound-check BYONM paths the same way as Global/Local modes, or always run `check_open` on the resolved target path
