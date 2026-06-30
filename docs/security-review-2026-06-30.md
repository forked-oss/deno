# Security Review — 2026-06-30

Commit scanned: `7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2`

**Findings:** 15 (no new findings in this scan)

## Known findings

- **High:** BYONM node_modules read guard skips permission checks for paths containing .. enabling traversal reads
- **High:** Environment-based HTTP proxy bypasses --deny-net in fetch() and WebSocket
- **High:** IPC-adopted TCP/UDP socket fds bypass --deny-net
- **High:** SQLite ATTACH bypass on writable file-backed databases
- **High:** node:child_process spawns Deno children with implicit -A bypassing parent permission sandbox
- **High:** node:inspector.open() bypasses --deny-sys=inspector enabling remote CDP code execution
- **Medium:** Deno.resolveDns() bypasses --deny-net for queried hostname
- **Medium:** OTLP OpenTelemetry exporter bypasses --deny-net enabling covert data exfiltration
- **Medium:** Unix pipe bind() bypasses Deno open/read/write permission checks
- **Medium:** WebSocket connections bypass --deny-net IP deny rules via numeric hostname aliases
- **Medium:** fetch() bypasses --deny-net IP deny rules via numeric hostname aliases
- **Medium:** node:dns.lookup and lookupService contact system DNS resolvers without --deny-net checks on resolver endpoints
- **Medium:** node:module require stat() skips --allow-read for paths ending in node_modules
- **Medium:** node:net.listen() bypasses --deny-net IP deny rules via numeric hostname aliases
- **Medium:** node:tls.getCACertificates() reads NODE_EXTRA_CA_CERTS without --allow-read
