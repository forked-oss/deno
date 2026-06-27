# Application Security Review

Automated security findings for **deno**.

- **Generated:** 2026-06-27 02:03 UTC
- **Scanned commit:** `7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2`
- **Active findings:** 14

## Summary

| Severity | Count |
|----------|------:|
| high | 5 |
| medium | 9 |

## Findings

### 1. BYONM node_modules read guard skips permission checks for paths containing .. enabling traversal reads

- **Severity:** high
- **Status:** active
- **Location:** cli/lib/npm/permission_checker.rs
- **Commit:** 7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2
- **Detected (PST):** 2026-06-19T19:05:00-07:00
- **Reported:** https://github.com/forked-oss/deno/pull/35
- **Attacker:** Sandboxed script using Node-compat require() in BYONM mode under scoped or denied read permissions
- **Controlled input:** Filesystem path containing a node_modules component plus .. segments such as /app/node_modules/../../../etc/passwd
- **Attack path:** ensure_read_permission in Byonm mode returns early when any path component equals node_modules without rejecting ParentDir unlike Global/Local modes; require loaders then read resolved paths outside the read sandbox
- **Impact:** Arbitrary file read outside the read permission sandbox via Node module loading

### 2. Environment-based HTTP proxy bypasses --deny-net in fetch() and WebSocket

- **Severity:** high
- **Status:** active
- **Location:** ext/fetch/proxy.rs
- **Commit:** 7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2
- **Detected (PST):** 2026-06-24T19:00:00-07:00
- **Attacker:** Untrusted script author or parent process controlling environment variables while Deno runs under --deny-net
- **Controlled input:** HTTP_PROXY, HTTPS_PROXY, ALL_PROXY, or NO_PROXY environment variables pointing at loopback or internal hosts
- **Attack path:** Proxies::from_env() loads proxy targets from process environment without PermissionsContainer check_net; fetch and WebSocket connectors route outbound connections through the configured proxy host, bypassing --deny-net checks that apply only to direct destination URLs
- **Impact:** Permission sandbox bypass enabling SSRF to localhost and internal networks via attacker-controlled proxy routing despite --deny-net

### 3. IPC-adopted TCP/UDP socket fds bypass --deny-net

- **Severity:** high
- **Status:** active
- **Location:** ext/node/ops/tcp_wrap.rs
- **Commit:** 7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2
- **Detected (PST):** 2026-06-16T19:01:00-07:00
- **Reported:** https://github.com/forked-oss/deno/pull/32
- **Attacker:** Untrusted JavaScript running with --deny-net and --allow-run
- **Controlled input:** Raw socket fd received over child_process IPC from a child granted network access
- **Attack path:** Child with --allow-net connects to internal target and passes fd via IPC; parent calls TCPWrap.open or op_node_udp_open with no check_net or check_net_resolved
- **Impact:** Full network access bypass enabling SSRF to loopback and internal services despite --deny-net when --allow-run is also granted

### 4. node:child_process spawns Deno children with implicit -A bypassing parent permission sandbox

- **Severity:** high
- **Status:** active
- **Location:** libs/node_shim/lib.rs
- **Commit:** 7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2
- **Detected (PST):** 2026-06-22T19:32:34-07:00
- **Reported:** https://github.com/forked-oss/deno/pull/38
- **Attacker:** Untrusted JavaScript running in a restricted Deno sandbox granted only --allow-run on the Deno binary
- **Controlled input:** child_process.spawn fork or exec targeting Deno.execPath with script path empty argv or shell command
- **Attack path:** op_node_translate_cli_args and translate_to_deno_args always inject run -A before scripts; parent check_run_permission validates only the binary path not child CLI flags
- **Impact:** Complete permission sandbox escape enabling arbitrary net read write run and sys access from a child Deno process

### 5. node:inspector.open() bypasses --deny-sys=inspector enabling remote CDP code execution

- **Severity:** high
- **Status:** active
- **Location:** ext/node/ops/inspector.rs
- **Commit:** 7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2
- **Detected (PST):** 2026-06-17T19:00:33-07:00
- **Reported:** https://github.com/forked-oss/deno/pull/33
- **Attacker:** Untrusted Deno or Node-compat script running under --deny-sys=inspector with --allow-net
- **Controlled input:** host and port passed to node:inspector.open() such as 0.0.0.0 and 9229
- **Attack path:** op_inspector_open calls check_net only while op_inspector_url and op_inspector_connect require check_sys(inspector); create_inspector_server exposes Chrome DevTools Protocol to remote clients
- **Impact:** Full runtime compromise via CDP Runtime.evaluate despite --deny-sys=inspector when bound beyond loopback

### 6. Deno.resolveDns() bypasses --deny-net for queried hostname

- **Severity:** medium
- **Status:** active
- **Location:** ext/net/ops.rs
- **Commit:** 7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2
- **Detected (PST):** 2026-06-13T19:25:43-07:00
- **Reported:** https://github.com/forked-oss/deno/pull/30
- **Attacker:** Untrusted Deno script author running under hostname-based --deny-net rules
- **Controlled input:** query hostname passed to Deno.resolveDns()
- **Attack path:** op_dns_resolve checks only DNS name-server IPs not the queried hostname then attacker connects to returned IP directly
- **Impact:** Complete bypass of hostname-based --deny-net rules

### 7. OTLP OpenTelemetry exporter bypasses --deny-net enabling covert data exfiltration

- **Severity:** medium
- **Status:** active
- **Location:** ext/telemetry/lib.rs
- **Commit:** 7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2
- **Detected (PST):** 2026-06-20T19:32:54-07:00
- **Reported:** https://github.com/forked-oss/deno/pull/36
- **Attacker:** Untrusted Deno script author running under --deny-net when host enables telemetry via OTEL_DENO=true
- **Controlled input:** Span log and metric attribute payloads via npm:@opentelemetry/api or captured console.log output when OTEL_DENO_CONSOLE=capture
- **Attack path:** HyperClient build_connector and HttpClient send open outbound HTTP gRPC or vsock connections with no PermissionsContainer check_net call; BatchSpanProcessor flushes attacker-controlled telemetry to configured OTLP endpoint
- **Impact:** Covert network egress and data exfiltration while --deny-net is in effect including to loopback collectors and internal endpoints

### 8. Unix pipe bind() bypasses Deno open/read/write permission checks

- **Severity:** medium
- **Status:** active
- **Location:** ext/node/ops/pipe_wrap.rs
- **Commit:** 7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2
- **Detected (PST):** 2026-06-16T19:01:00-07:00
- **Reported:** https://github.com/forked-oss/deno/pull/32
- **Attacker:** Untrusted JavaScript using Node-compat net on Unix domain sockets under --deny-read or --deny-write
- **Controlled input:** Unix socket path passed to PipeWrap.bind(path)
- **Attack path:** PipeWrap.bind is fast with no check_open; kernel creates socket inode before listen() permission check runs
- **Impact:** Permission bypass for Unix socket squatting and DoS in shared directories such as /tmp

### 9. WebSocket connections bypass --deny-net IP deny rules via numeric hostname aliases

- **Severity:** medium
- **Status:** active
- **Location:** ext/websocket/lib.rs
- **Commit:** 7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2
- **Detected (PST):** 2026-05-31T18:32:57-07:00
- **Attacker:** Untrusted Deno script author
- **Controlled input:** WebSocket URL host such as 2130706433 or 0x7f000001
- **Attack path:** WebSocket permission check calls check_net_url only; async handshake resolves numeric alias to loopback with no check_net_resolved
- **Impact:** Localhost SSRF despite deny-net policy via WebSocket API

### 10. fetch() bypasses --deny-net IP deny rules via numeric hostname aliases

- **Severity:** medium
- **Status:** active
- **Location:** ext/fetch/lib.rs
- **Commit:** 7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2
- **Detected (PST):** 2026-05-31T18:32:57-07:00
- **Attacker:** Untrusted Deno script author or SSRF gadget inside a sandboxed script
- **Controlled input:** HTTP(S) URL host such as 2130706433 or 0x7f000001
- **Attack path:** op_fetch calls check_net_url only; decimal or hex hosts parse as FQDNs so deny rules do not match and Hyper connects to loopback without check_net_resolved unlike Deno.connect
- **Impact:** Permission sandbox bypass enabling SSRF to localhost despite --deny-net=127.0.0.1 or 127.0.0.0/8

### 11. node:dns.lookup and lookupService contact system DNS resolvers without --deny-net checks on resolver endpoints

- **Severity:** medium
- **Status:** active
- **Location:** ext/node/ops/dns.rs
- **Commit:** 7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2
- **Detected (PST):** 2026-06-19T19:05:00-07:00
- **Reported:** https://github.com/forked-oss/deno/pull/35
- **Attacker:** Sandboxed script using Node-compat DNS APIs under partial --deny-net rules
- **Controlled input:** Hostname or IP passed to dns.lookup() or dns.lookupService()
- **Attack path:** op_node_getaddrinfo and op_node_getnameinfo call check_net only on the query target not system resolver addresses; libc getaddrinfo/getnameinfo sends outbound DNS to denied resolver IPs
- **Impact:** Permission-model bypass for outbound DNS traffic enabling SSRF-style egress to internal DNS infrastructure under partial deny-net configs

### 12. node:module require stat() skips --allow-read for paths ending in node_modules

- **Severity:** medium
- **Status:** active
- **Location:** ext/node/ops/require.rs
- **Commit:** 7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2
- **Detected (PST):** 2026-06-16T19:01:00-07:00
- **Reported:** https://github.com/forked-oss/deno/pull/32
- **Attacker:** Untrusted JavaScript using Node-compat module loading under restrictive read sandbox
- **Controlled input:** Filesystem paths ending with node_modules such as /etc/node_modules passed into require resolution stat()
- **Attack path:** op_require_stat skips ensure_read_permission when path.ends_with(node_modules) but still calls fs_metadata returning file, directory, or absent codes
- **Impact:** Permission-model bypass enabling filesystem reconnaissance oracle without read permission on attacker-chosen probe paths

### 13. node:net.listen() bypasses --deny-net IP deny rules via numeric hostname aliases

- **Severity:** medium
- **Status:** active
- **Location:** ext/node/ops/tcp_wrap.rs
- **Commit:** 7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2
- **Detected (PST):** 2026-06-14T19:20:00-07:00
- **Reported:** https://github.com/forked-oss/deno/pull/31
- **Attacker:** Untrusted Deno or Node-compat script running with --allow-net and hostname or IP-based --deny-net rules
- **Controlled input:** Bind hostname passed to server.listen(port, host) such as 2130706433 or 0x7f000001
- **Attack path:** bind_inner and bind6 call check_net on the alias only; the OS resolver maps numeric aliases to 127.0.0.1 but no check_net_resolved runs before uv_tcp_bind unlike node:net.connect, node:dgram, and Deno.listen
- **Impact:** Permission sandbox bypass enabling TCP listeners on denied loopback addresses for local backdoors or pivoting to localhost-only services

### 14. node:tls.getCACertificates() reads NODE_EXTRA_CA_CERTS without --allow-read

- **Severity:** medium
- **Status:** active
- **Location:** ext/node/ops/tls.rs
- **Commit:** 7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2
- **Detected (PST):** 2026-06-17T19:00:33-07:00
- **Reported:** https://github.com/forked-oss/deno/pull/33
- **Attacker:** Untrusted script with --allow-sys=ca but --deny-read
- **Controlled input:** kind argument extra or default with NODE_EXTRA_CA_CERTS environment path
- **Attack path:** op_node_get_ca_certificates checks only check_sys(ca) then parse_extra_ca_certs fs_read_to_string on env path without ensure_read_permission
- **Impact:** Arbitrary PEM file read bypassing read sandbox for exfiltration over allowed network channels
