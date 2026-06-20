# Application Security Review — deno

**Scanned commit:** `7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2`
**Review date:** 2026-06-19 (PST)

Validated medium, high, and critical findings with end-to-end attack paths.
This document is for maintainer triage; follow each project's security disclosure process before public discussion.

## 1. [HIGH] IPC-adopted TCP/UDP socket fds bypass --deny-net

- **Location:** `ext/node/ops/tcp_wrap.rs`
- **Attacker:** Untrusted JavaScript running with --deny-net and --allow-run
- **Controlled input:** Raw socket fd received over child_process IPC from a child granted network access
- **Attack path:** Child with --allow-net connects to internal target and passes fd via IPC; parent calls TCPWrap.open or op_node_udp_open with no check_net or check_net_resolved
- **Impact:** Full network access bypass enabling SSRF to loopback and internal services despite --deny-net when --allow-run is also granted

## 2. [HIGH] node:inspector.open() bypasses --deny-sys=inspector enabling remote CDP code execution

- **Location:** `ext/node/ops/inspector.rs`
- **Attacker:** Untrusted Deno or Node-compat script running under --deny-sys=inspector with --allow-net
- **Controlled input:** host and port passed to node:inspector.open() such as 0.0.0.0 and 9229
- **Attack path:** op_inspector_open calls check_net only while op_inspector_url and op_inspector_connect require check_sys(inspector); create_inspector_server exposes Chrome DevTools Protocol to remote clients
- **Impact:** Full runtime compromise via CDP Runtime.evaluate despite --deny-sys=inspector when bound beyond loopback

## 3. [HIGH] BYONM node_modules read guard skips permission checks for paths containing .. enabling traversal reads

- **Location:** `cli/lib/npm/permission_checker.rs`
- **Attacker:** Sandboxed script using Node-compat require() in BYONM mode under scoped or denied read permissions
- **Controlled input:** Filesystem path containing a node_modules component plus .. segments such as /app/node_modules/../../../etc/passwd
- **Attack path:** ensure_read_permission in Byonm mode returns early when any path component equals node_modules without rejecting ParentDir unlike Global/Local modes; require loaders then read resolved paths outside the read sandbox
- **Impact:** Arbitrary file read outside the read permission sandbox via Node module loading

## 4. [MEDIUM] fetch() bypasses --deny-net IP deny rules via numeric hostname aliases

- **Location:** `ext/fetch/lib.rs`
- **Attacker:** Untrusted Deno script author or SSRF gadget inside a sandboxed script
- **Controlled input:** HTTP(S) URL host such as 2130706433 or 0x7f000001
- **Attack path:** op_fetch calls check_net_url only; decimal or hex hosts parse as FQDNs so deny rules do not match and Hyper connects to loopback without check_net_resolved unlike Deno.connect
- **Impact:** Permission sandbox bypass enabling SSRF to localhost despite --deny-net=127.0.0.1 or 127.0.0.0/8

## 5. [MEDIUM] WebSocket connections bypass --deny-net IP deny rules via numeric hostname aliases

- **Location:** `ext/websocket/lib.rs`
- **Attacker:** Untrusted Deno script author
- **Controlled input:** WebSocket URL host such as 2130706433 or 0x7f000001
- **Attack path:** WebSocket permission check calls check_net_url only; async handshake resolves numeric alias to loopback with no check_net_resolved
- **Impact:** Localhost SSRF despite deny-net policy via WebSocket API

## 6. [MEDIUM] Deno.resolveDns() bypasses --deny-net for queried hostname

- **Location:** `ext/net/ops.rs`
- **Attacker:** Untrusted Deno script author running under hostname-based --deny-net rules
- **Controlled input:** query hostname passed to Deno.resolveDns()
- **Attack path:** op_dns_resolve checks only DNS name-server IPs not the queried hostname then attacker connects to returned IP directly
- **Impact:** Complete bypass of hostname-based --deny-net rules

## 7. [MEDIUM] node:net.listen() bypasses --deny-net IP deny rules via numeric hostname aliases

- **Location:** `ext/node/ops/tcp_wrap.rs`
- **Attacker:** Untrusted Deno or Node-compat script running with --allow-net and hostname or IP-based --deny-net rules
- **Controlled input:** Bind hostname passed to server.listen(port, host) such as 2130706433 or 0x7f000001
- **Attack path:** bind_inner and bind6 call check_net on the alias only; the OS resolver maps numeric aliases to 127.0.0.1 but no check_net_resolved runs before uv_tcp_bind unlike node:net.connect, node:dgram, and Deno.listen
- **Impact:** Permission sandbox bypass enabling TCP listeners on denied loopback addresses for local backdoors or pivoting to localhost-only services

## 8. [MEDIUM] node:module require stat() skips --allow-read for paths ending in node_modules

- **Location:** `ext/node/ops/require.rs`
- **Attacker:** Untrusted JavaScript using Node-compat module loading under restrictive read sandbox
- **Controlled input:** Filesystem paths ending with node_modules such as /etc/node_modules passed into require resolution stat()
- **Attack path:** op_require_stat skips ensure_read_permission when path.ends_with(node_modules) but still calls fs_metadata returning file, directory, or absent codes
- **Impact:** Permission-model bypass enabling filesystem reconnaissance oracle without read permission on attacker-chosen probe paths

## 9. [MEDIUM] Unix pipe bind() bypasses Deno open/read/write permission checks

- **Location:** `ext/node/ops/pipe_wrap.rs`
- **Attacker:** Untrusted JavaScript using Node-compat net on Unix domain sockets under --deny-read or --deny-write
- **Controlled input:** Unix socket path passed to PipeWrap.bind(path)
- **Attack path:** PipeWrap.bind is fast with no check_open; kernel creates socket inode before listen() permission check runs
- **Impact:** Permission bypass for Unix socket squatting and DoS in shared directories such as /tmp

## 10. [MEDIUM] node:tls.getCACertificates() reads NODE_EXTRA_CA_CERTS without --allow-read

- **Location:** `ext/node/ops/tls.rs`
- **Attacker:** Untrusted script with --allow-sys=ca but --deny-read
- **Controlled input:** kind argument extra or default with NODE_EXTRA_CA_CERTS environment path
- **Attack path:** op_node_get_ca_certificates checks only check_sys(ca) then parse_extra_ca_certs fs_read_to_string on env path without ensure_read_permission
- **Impact:** Arbitrary PEM file read bypassing read sandbox for exfiltration over allowed network channels

## 11. [MEDIUM] node:dns.lookup and lookupService contact system DNS resolvers without --deny-net checks on resolver endpoints

- **Location:** `ext/node/ops/dns.rs`
- **Attacker:** Sandboxed script using Node-compat DNS APIs under partial --deny-net rules
- **Controlled input:** Hostname or IP passed to dns.lookup() or dns.lookupService()
- **Attack path:** op_node_getaddrinfo and op_node_getnameinfo call check_net only on the query target not system resolver addresses; libc getaddrinfo/getnameinfo sends outbound DNS to denied resolver IPs
- **Impact:** Permission-model bypass for outbound DNS traffic enabling SSRF-style egress to internal DNS infrastructure under partial deny-net configs
