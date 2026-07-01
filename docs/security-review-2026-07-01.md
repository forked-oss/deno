# Security Review — 2026-07-01

Commit scanned: `7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2`

**Findings:** 18 (3 new in this scan)

## New findings (this scan)

### High: process.loadEnvFile() mutates OS environment without --allow-env enabling secret exfiltration via child processes

- **Location:** `ext/node/lib.rs`
- **Attacker:** Untrusted code running under --deny-env with read access to a .env file and --allow-run for subprocesses
- **Attack path:** op_node_load_env_file checks only file read permission then calls env::set_var for each pair; compute_run_env copies full OS environment via std::env::vars_os into spawned children without per-variable env permission filtering
- **Impact:** Complete --deny-env bypass for subprocess inheritance enabling secret exfiltration to child processes

### High: node:child_process with shell:true executes shell redirections outside Deno read/write permission checks

- **Location:** `ext/node/polyfills/internal/child_process.ts`
- **Attacker:** Untrusted code with --allow-run for /bin/sh and --deny-read/--deny-write
- **Attack path:** Polyfill wraps attacker string as /bin/sh -c with no permission checks on file operands; run permission validates only the shell binary while the shell performs redirects with full OS privileges
- **Impact:** Arbitrary host file read and write outside the Deno permission sandbox when shell:true is used

### Medium: node:sqlite DatabaseSync.loadExtension() loads native libraries without --allow-read on extension path

- **Location:** `ext/node_sqlite/database.rs`
- **Attacker:** Untrusted code with --allow-ffi and allowExtension:true but restricted --allow-read
- **Attack path:** load_extension checks only check_ffi_all without ensure_read_permission then sqlite3_load_extension/dlopen reads the shared object from a denied path
- **Impact:** Native code execution and filesystem reads via dlopen outside the read permission model

## All tracked findings

- **High:** fetch() bypasses --deny-net IP deny rules via numeric hostname aliases
- **High:** WebSocket connections bypass --deny-net IP deny rules via numeric hostname aliases
- **High:** Deno.resolveDns() bypasses --deny-net for queried hostname
- **High:** node:net.listen() bypasses --deny-net IP deny rules via numeric hostname aliases
- **High:** IPC-adopted TCP/UDP socket fds bypass --deny-net
- **Medium:** node:module require stat() skips --allow-read for paths ending in node_modules
- **Medium:** Unix pipe bind() bypasses Deno open/read/write permission checks
- **High:** node:inspector.open() bypasses --deny-sys=inspector enabling remote CDP code execution
- **Medium:** node:tls.getCACertificates() reads NODE_EXTRA_CA_CERTS without --allow-read
- **High:** BYONM node_modules read guard skips permission checks for paths containing .. enabling traversal reads
- **Medium:** node:dns.lookup and lookupService contact system DNS resolvers without --deny-net checks on resolver endpoints
- **High:** OTLP OpenTelemetry exporter bypasses --deny-net enabling covert data exfiltration
- **High:** node:child_process spawns Deno children with implicit -A bypassing parent permission sandbox
- **High:** Environment-based HTTP proxy bypasses --deny-net in fetch() and WebSocket
- **High:** SQLite ATTACH bypass on writable file-backed databases
- **High:** process.loadEnvFile() mutates OS environment without --allow-env enabling secret exfiltration via child processes
- **High:** node:child_process with shell:true executes shell redirections outside Deno read/write permission checks
- **High:** node:sqlite DatabaseSync.loadExtension() loads native libraries without --allow-read on extension path
