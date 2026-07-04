# Application Security Review Findings

Repository: [deno](https://github.com/forked-oss/deno)

Total active findings: 19

## fetch() bypasses --deny-net IP deny rules via numeric hostname aliases

**Severity:** medium

**Location:** ext/fetch/lib.rs

**Attacker:** Untrusted Deno script author or SSRF gadget inside a sandboxed script

**Controlled input:** HTTP(S) URL host such as 2130706433 or 0x7f000001

**Attack path:** op_fetch calls check_net_url only; decimal or hex hosts parse as FQDNs so deny rules do not match and Hyper connects to loopback without check_net_resolved unlike Deno.connect

**Impact:** Permission sandbox bypass enabling SSRF to localhost despite --deny-net=127.0.0.1 or 127.0.0.0/8

## WebSocket connections bypass --deny-net IP deny rules via numeric hostname aliases

**Severity:** medium

**Location:** ext/websocket/lib.rs

**Attacker:** Untrusted Deno script author

**Controlled input:** WebSocket URL host such as 2130706433 or 0x7f000001

**Attack path:** WebSocket permission check calls check_net_url only; async handshake resolves numeric alias to loopback with no check_net_resolved

**Impact:** Localhost SSRF despite deny-net policy via WebSocket API

## Deno.resolveDns() bypasses --deny-net for queried hostname

**Severity:** medium

**Location:** ext/net/ops.rs

**Attacker:** Untrusted Deno script author running under hostname-based --deny-net rules

**Controlled input:** query hostname passed to Deno.resolveDns()

**Attack path:** op_dns_resolve checks only DNS name-server IPs not the queried hostname then attacker connects to returned IP directly

**Impact:** Complete bypass of hostname-based --deny-net rules

## node:net.listen() bypasses --deny-net IP deny rules via numeric hostname aliases

**Severity:** medium

**Location:** ext/node/ops/tcp_wrap.rs

**Attacker:** Untrusted Deno or Node-compat script running with --allow-net and hostname or IP-based --deny-net rules

**Controlled input:** Bind hostname passed to server.listen(port, host) such as 2130706433 or 0x7f000001

**Attack path:** bind_inner and bind6 call check_net on the alias only; the OS resolver maps numeric aliases to 127.0.0.1 but no check_net_resolved runs before uv_tcp_bind unlike node:net.connect, node:dgram, and Deno.listen

**Impact:** Permission sandbox bypass enabling TCP listeners on denied loopback addresses for local backdoors or pivoting to localhost-only services

## IPC-adopted TCP/UDP socket fds bypass --deny-net

**Severity:** high

**Location:** ext/node/ops/tcp_wrap.rs

**Attacker:** Untrusted JavaScript running with --deny-net and --allow-run

**Controlled input:** Raw socket fd received over child_process IPC from a child granted network access

**Attack path:** Child with --allow-net connects to internal target and passes fd via IPC; parent calls TCPWrap.open or op_node_udp_open with no check_net or check_net_resolved

**Impact:** Full network access bypass enabling SSRF to loopback and internal services despite --deny-net when --allow-run is also granted

## node:module require stat() skips --allow-read for paths ending in node_modules

**Severity:** medium

**Location:** ext/node/ops/require.rs

**Attacker:** Untrusted JavaScript using Node-compat module loading under restrictive read sandbox

**Controlled input:** Filesystem paths ending with node_modules such as /etc/node_modules passed into require resolution stat()

**Attack path:** op_require_stat skips ensure_read_permission when path.ends_with(node_modules) but still calls fs_metadata returning file, directory, or absent codes

**Impact:** Permission-model bypass enabling filesystem reconnaissance oracle without read permission on attacker-chosen probe paths

## Unix pipe bind() bypasses Deno open/read/write permission checks

**Severity:** medium

**Location:** ext/node/ops/pipe_wrap.rs

**Attacker:** Untrusted JavaScript using Node-compat net on Unix domain sockets under --deny-read or --deny-write

**Controlled input:** Unix socket path passed to PipeWrap.bind(path)

**Attack path:** PipeWrap.bind is fast with no check_open; kernel creates socket inode before listen() permission check runs

**Impact:** Permission bypass for Unix socket squatting and DoS in shared directories such as /tmp

## node:inspector.open() bypasses --deny-sys=inspector enabling remote CDP code execution

**Severity:** high

**Location:** ext/node/ops/inspector.rs

**Attacker:** Untrusted Deno or Node-compat script running under --deny-sys=inspector with --allow-net

**Controlled input:** host and port passed to node:inspector.open() such as 0.0.0.0 and 9229

**Attack path:** op_inspector_open calls check_net only while op_inspector_url and op_inspector_connect require check_sys(inspector); create_inspector_server exposes Chrome DevTools Protocol to remote clients

**Impact:** Full runtime compromise via CDP Runtime.evaluate despite --deny-sys=inspector when bound beyond loopback

## node:tls.getCACertificates() reads NODE_EXTRA_CA_CERTS without --allow-read

**Severity:** medium

**Location:** ext/node/ops/tls.rs

**Attacker:** Untrusted script with --allow-sys=ca but --deny-read

**Controlled input:** kind argument extra or default with NODE_EXTRA_CA_CERTS environment path

**Attack path:** op_node_get_ca_certificates checks only check_sys(ca) then parse_extra_ca_certs fs_read_to_string on env path without ensure_read_permission

**Impact:** Arbitrary PEM file read bypassing read sandbox for exfiltration over allowed network channels

## BYONM node_modules read guard skips permission checks for paths containing .. enabling traversal reads

**Severity:** high

**Location:** cli/lib/npm/permission_checker.rs

**Attacker:** Sandboxed script using Node-compat require() in BYONM mode under scoped or denied read permissions

**Controlled input:** Filesystem path containing a node_modules component plus .. segments such as /app/node_modules/../../../etc/passwd

**Attack path:** ensure_read_permission in Byonm mode returns early when any path component equals node_modules without rejecting ParentDir unlike Global/Local modes; require loaders then read resolved paths outside the read sandbox

**Impact:** Arbitrary file read outside the read permission sandbox via Node module loading

## node:dns.lookup and lookupService contact system DNS resolvers without --deny-net checks on resolver endpoints

**Severity:** medium

**Location:** ext/node/ops/dns.rs

**Attacker:** Sandboxed script using Node-compat DNS APIs under partial --deny-net rules

**Controlled input:** Hostname or IP passed to dns.lookup() or dns.lookupService()

**Attack path:** op_node_getaddrinfo and op_node_getnameinfo call check_net only on the query target not system resolver addresses; libc getaddrinfo/getnameinfo sends outbound DNS to denied resolver IPs

**Impact:** Permission-model bypass for outbound DNS traffic enabling SSRF-style egress to internal DNS infrastructure under partial deny-net configs

## OTLP OpenTelemetry exporter bypasses --deny-net enabling covert data exfiltration

**Severity:** medium

**Location:** ext/telemetry/lib.rs

**Attacker:** Untrusted Deno script author running under --deny-net when host enables telemetry via OTEL_DENO=true

**Controlled input:** Span log and metric attribute payloads via npm:@opentelemetry/api or captured console.log output when OTEL_DENO_CONSOLE=capture

**Attack path:** HyperClient build_connector and HttpClient send open outbound HTTP gRPC or vsock connections with no PermissionsContainer check_net call; BatchSpanProcessor flushes attacker-controlled telemetry to configured OTLP endpoint

**Impact:** Covert network egress and data exfiltration while --deny-net is in effect including to loopback collectors and internal endpoints

## node:child_process spawns Deno children with implicit -A bypassing parent permission sandbox

**Severity:** high

**Location:** libs/node_shim/lib.rs

**Attacker:** Untrusted JavaScript running in a restricted Deno sandbox granted only --allow-run on the Deno binary

**Controlled input:** child_process.spawn fork or exec targeting Deno.execPath with script path empty argv or shell command

**Attack path:** op_node_translate_cli_args and translate_to_deno_args always inject run -A before scripts; parent check_run_permission validates only the binary path not child CLI flags

**Impact:** Complete permission sandbox escape enabling arbitrary net read write run and sys access from a child Deno process

## Environment-based HTTP proxy bypasses --deny-net in fetch() and WebSocket

**Severity:** high

**Location:** ext/fetch/proxy.rs

**Attacker:** Untrusted script author or parent process controlling environment variables while Deno runs under --deny-net

**Controlled input:** HTTP_PROXY, HTTPS_PROXY, ALL_PROXY, or NO_PROXY environment variables pointing at loopback or internal hosts

**Attack path:** Proxies::from_env() loads proxy targets from process environment without PermissionsContainer check_net; fetch and WebSocket connectors route outbound connections through the configured proxy host, bypassing --deny-net checks that apply only to direct destination URLs

**Impact:** Permission sandbox bypass enabling SSRF to localhost and internal networks via attacker-controlled proxy routing despite --deny-net

## SQLite ATTACH bypass on writable file-backed databases

**Severity:** high

**Location:** ext/node_sqlite/database.rs

**Attacker:** Sandboxed Deno script using node:sqlite under scoped read/write permissions without full filesystem access

**Controlled input:** db.limits.attach value and ATTACH DATABASE target path

**Attack path:** Writable file-backed open_db sets only SQLITE_LIMIT_ATTACHED when attach is disabled but omits SQLITE_DBCONFIG_ENABLE_ATTACH_WRITE unlike in-memory and read-only paths; attach setter raises limit without permission re-check enabling ATTACH outside sandbox

**Impact:** Arbitrary file read and write outside Deno filesystem permission model via SQLite attach

## process.loadEnvFile() mutates OS environment without --allow-env enabling secret exfiltration via child processes

**Severity:** high

**Location:** ext/node/lib.rs

**Attacker:** Untrusted code running under --deny-env with read access to a .env file and --allow-run for subprocesses

**Controlled input:** Path and key/value pairs loaded via process.loadEnvFile()

**Attack path:** op_node_load_env_file checks only file read permission then calls env::set_var for each pair; compute_run_env copies full OS environment via std::env::vars_os into spawned children without per-variable env permission filtering

**Impact:** Complete --deny-env bypass for subprocess inheritance enabling secret exfiltration to child processes

## node:child_process with shell:true executes shell redirections outside Deno read/write permission checks

**Severity:** high

**Location:** ext/node/polyfills/internal/child_process.ts

**Attacker:** Untrusted code with --allow-run for /bin/sh and --deny-read/--deny-write

**Controlled input:** Command string passed to spawn/exec with shell:true such as cat /etc/passwd > /tmp/leak

**Attack path:** Polyfill wraps attacker string as /bin/sh -c with no permission checks on file operands; run permission validates only the shell binary while the shell performs redirects with full OS privileges

**Impact:** Arbitrary host file read and write outside the Deno permission sandbox when shell:true is used

## node:sqlite DatabaseSync.loadExtension() loads native libraries without --allow-read on extension path

**Severity:** medium

**Location:** ext/node_sqlite/database.rs

**Attacker:** Untrusted code with --allow-ffi and allowExtension:true but restricted --allow-read

**Controlled input:** path argument to db.loadExtension() pointing outside the read sandbox

**Attack path:** load_extension checks only check_ffi_all without ensure_read_permission then sqlite3_load_extension/dlopen reads the shared object from a denied path

**Impact:** Native code execution and filesystem reads via dlopen outside the read permission model

## Deno.Command and child_process custom env bypass --deny-env and partial --allow-env for spawned processes

**Severity:** medium

**Location:** ext/process/lib.rs

**Attacker:** Untrusted script running with --allow-run under restrictive env sandbox such as --deny-env=SECRET or partial --allow-env

**Controlled input:** env option passed to Deno.Command or child_process.spawn such as { SECRET: injected }

**Attack path:** compute_run_env merges attacker arg_envs into child environment with no PermissionsContainer check_env call unlike op_set_env on Deno.env APIs

**Impact:** Permission sandbox bypass enabling injection of denied environment variables into child processes including NODE_OPTIONS and DENO_* for further escalation
