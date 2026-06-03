# Application Security Review

Commit: `7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2`  
Branch: `cursor/application-security-review-7b43`

## Findings

### 1. [Medium] fetch() bypasses --deny-net IP deny rules via numeric hostname aliases

- **Location:** `ext/fetch/lib.rs`
- **Attacker:** Untrusted Deno script author
- **Controlled input:** HTTP(S) URL host such as 2130706433 or 0x7f000001
- **Attack path:** op_fetch calls check_net_url only; decimal/hex hosts bypass deny rules and connect to loopback
- **Impact:** SSRF to localhost despite --deny-net policy
- **Remediation:** Apply check_net_resolved after DNS like Deno.connect

### 2. [Medium] WebSocket connections bypass --deny-net IP deny rules via numeric hostname aliases

- **Location:** `ext/websocket/lib.rs`
- **Attacker:** Untrusted Deno script author
- **Controlled input:** WebSocket URL host such as 2130706433
- **Attack path:** WebSocket permission check calls check_net_url only without check_net_resolved
- **Impact:** Localhost SSRF via WebSocket API
- **Remediation:** Resolve and check IP after handshake target resolution

### 3. [High] node:child_process translation injects -A and bypasses parent permission sandbox

- **Location:** `libs/node_shim/lib.rs`
- **Attacker:** Untrusted code using node:child_process compat in restricted Deno
- **Controlled input:** spawn(Deno.execPath(), ['-e', ...])
- **Attack path:** translate_to_deno_args appends deno run -A; check_run_permission validates only executable path
- **Impact:** Child Deno runs with all permissions
- **Remediation:** Propagate parent permission flags to translated child argv

### 4. [Medium] BYONM node_modules path allows read bypass via parent-directory traversal

- **Location:** `cli/lib/npm/permission_checker.rs`
- **Attacker:** Untrusted code with BYONM and tight --allow-read
- **Controlled input:** ESM import URL with node_modules and .. components
- **Attack path:** Byonm mode skips read check when path contains node_modules without rejecting ParentDir
- **Impact:** Arbitrary local file read outside grant
- **Remediation:** Canonicalize paths and reject .. in BYONM checker
