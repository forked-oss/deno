# Application Security Review Findings

Scanned commit: `7a7b8d6a6e3bc22c53af6450a3bfc7bed7ba67e2`

## Medium: fetch() bypasses --deny-net IP deny rules via numeric hostname aliases

**Location:** `ext/fetch/lib.rs`

**Attacker:** Untrusted Deno script author or SSRF gadget inside a sandboxed script.

**Controlled input:** HTTP(S) URL host such as `2130706433` or `0x7f000001`.

**Attack path:** `op_fetch` calls `check_net_url` only; decimal or hex hosts parse as FQDNs so deny rules do not match and Hyper connects to loopback without `check_net_resolved`, unlike `Deno.connect`.

**Impact:** Permission sandbox bypass enabling SSRF to localhost despite `--deny-net=127.0.0.1` or `127.0.0.0/8`.

**Remediation:** Call `check_net_resolved` after DNS resolution in the fetch client, matching the pattern used in `Deno.connect()`.

## Medium: WebSocket connections bypass --deny-net IP deny rules via numeric hostname aliases

**Location:** `ext/websocket/lib.rs`

**Attacker:** Untrusted Deno script author.

**Controlled input:** WebSocket URL host such as `2130706433` or `0x7f000001`.

**Attack path:** WebSocket permission check calls `check_net_url` only; async handshake resolves numeric alias to loopback with no `check_net_resolved`.

**Impact:** Localhost SSRF despite deny-net policy via WebSocket API.

**Remediation:** Add post-resolution deny check in the WebSocket handshake path.

## Medium: node:net listen bypasses --deny-net via numeric hostname aliases

**Location:** `ext/node/ops/tcp_wrap.rs`

**Attacker:** Untrusted script using Node.js `node:net` compat (`server.listen()` / `socket.bind()`).

**Controlled input:** Bind/listen `address` string (e.g. `"2130706433"`, `"0x7f000001"`).

**Attack path:** `bind_inner()` calls `check_net()` on the raw hostname string. `Host::parse_for_query("2130706433")` fails IP parsing and treats it as an FQDN, so `--deny-net=127.0.0.1` does not match. `to_socket_addrs()` resolves the alias to `127.0.0.1` and `uv_tcp_bind()` binds with no `check_net_resolved()` call. The same file's `connect()` path already performs the post-resolution check.

**Impact:** Bypasses `--deny-net` loopback/private-IP deny rules to bind/listen on denied addresses.

**Remediation:** Add `check_net_resolved()` after address resolution in `bind_inner()`, matching `connect()`.

## Medium: Remote module loading bypasses --deny-net entirely

**Location:** `libs/resolver/file_fetcher.rs`

**Attacker:** Untrusted script performing dynamic `import()` with import permission.

**Controlled input:** Module specifier URL hostname (e.g. `http://2130706433:8080/exfil.ts`).

**Attack path:** `validate_fetch()` calls only `permissions.check_specifier()`, which checks import permission, not net permission. For `http`/`https` specifiers, no `check_net_url()` or `check_net_resolved()` is invoked. `file_fetcher.fetch_remote_no_follow()` performs the HTTP request; numeric hostname passes import permission as an FQDN and OS resolver connects to `127.0.0.1`.

**Impact:** `--deny-net` does not apply to remote module fetches at all. With `--allow-import` or an allowlisted host, a script can SSRF to internal services even when `fetch()` would be blocked.

**Remediation:** Enforce net permission checks (including post-resolution deny) on remote module fetches.

## Medium: Deno.openKv() remote backend bypasses --deny-net via numeric hostname aliases

**Location:** `ext/kv/remote.rs`

**Attacker:** Untrusted script calling `Deno.openKv("https://2130706433:443/...")`.

**Controlled input:** Remote KV database URL hostname.

**Attack path:** `RemoteDbHandler::open()` and `PermissionChecker::check_net_url()` call `check_net_url()` only. Numeric alias `"2130706433"` is not matched against `--deny-net=127.0.0.1`. `FetchClient` sends HTTP requests; DNS resolves to `127.0.0.1` with no post-resolution deny check.

**Impact:** SSRF to denied internal addresses via Deno KV remote HTTP transport when `--deny-net` is relied on as a sandbox boundary.

**Remediation:** Add `check_net_resolved()` after URL resolution in the KV remote transport path.
