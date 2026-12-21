# Latch Standard Specification (v1)

> **Status: `v1-alpha` (Pre-1.0, Un-Audited)**
>
> Latch (`0.1.x`) is pre-1.0 software and has not undergone a formal third-party security or cryptographic audit. The `v: 1` wire contracts defined in this specification are frozen for additive-only changes within v1. Any breaking wire change requires incrementing the protocol version to `v: 2`. The `audit-v1` record encoding and hash chain are permanently frozen.

Latch is an open standard and reference broker for agent authentication. It keeps raw credentials out of agent contexts, mediates every use through attenuated capability leases, and isolates callers at the operating-system and process-tree level.

This specification defines Latch as five decoupled planes with strict wire contracts. No core protocol message, capability type, or default path depends on a specific browser, agent harness, password manager, or deployment tool.

## 1. Overview and Design Invariants

Six invariants govern every conforming Latch implementation:

1. **Zero target-app code.** Unmodified programs and SDKs (`curl`, `gh`, `aws`, `git`, `docker`, `ssh`, Python, Node, and Rust HTTP clients) work through standard environment variables, `HTTPS_PROXY`, `SSH_AUTH_SOCK`, base-URL overrides, or standard credential helpers. If a target program must add custom proxy flags, custom CA handling, or an unauthenticated transport mode to work with Latch, that is a defect in the runtime facade.
2. **Value-free agent plane.** Agents inspect metadata, request leases, and execute commands or sign-in ceremonies. Raw passwords, API tokens, TOTP seeds, SSH private keys, and passkey private keys never enter the agent context unless an explicit, audited `reveal` capability is granted.
3. **One owner per plane.** Policy, leases, and auditing live in the core broker. Browser DOM interaction lives in the browser adapter. Human approval UX lives in pluggable approvers. Secret storage and sync live in vault providers. None of these layers reach into another layer's private files, sockets, or internal formats.
4. **CLI-first agent interface.** The primary agent interface is `agent.sock`, exposed through the `latch` CLI and standard OS or network facades rather than an MCP server. Process-wrapping facades enforce process-tree taint and avoid injecting unused tool schemas into every agent turn. Remote MCP servers that require OAuth 2.1 work transparently through the HTTP proxy plane.
5. **Fail-closed cryptographic escalation.** Human approvals use hardware-backed signatures (`es256-der` or `webauthn-es256`) verified locally by the broker against enrolled public keys, independent of whichever UI or relay transported the signature.
6. **OS peer credentials and process-tree taint.** Kernel peer credentials (`LOCAL_PEERCRED` on macOS, `SO_PEERCRED` on Linux) separate OS users and socket classes. Process-tree taint keyed by `(pid, start_time_us)` blocks secret-bearing child processes from calling back into the broker, even on single-user machines.

## 2. Architecture and Five Decoupled Planes

```text
                +-------------------------------------------+
                |  Target Apps and SDKs (Zero Latch Code)   |
                |  env/stdin, *_BASE_URL, HTTPS_PROXY,      |
                |  SSH_AUTH_SOCK, git/docker helpers        |
                +---------------------+---------------------+
                                      |
  +-----------------------------------+-----------------------------------+
  | Plane 2: Agent Plane (CLI and Facades over agent.sock, agent-v1)      |
  | latch run | catalog | items | request | inject | generate | browser   |
  +-----------------------------------+-----------------------------------+
                                      |
+-------------------------------------+-------------------------------------+
| Plane 1: Core Broker, Policy, Leases, and Audit Ledger (latchd, audit-v1) |
| - Unified addressing: cap:<id>, latch://<v>/<item>/<field>, deadbolt://   |
| - Monotonic timer-scoped leases, cooldowns, hash-chained JSONL audit      |
| - Optional listeners bind only when configured                            |
+------------+------------------------------------+-------------------------+
             |                                    |
+------------+---------------------+  +-----------+-------------------------+
| Plane 3: Browser Plane           |  | Plane 4: Hardware Approval Plane    |
| browser.sock (browser-v1)        |  | latch-approval-v1 (fan-out)         |
| - Pull mode (Playwright/CDP)     |  | - local_secure_enclave (Touch ID)   |
| - Push mode (browser fill)       |  | - local_fido2 / exec                |
| - latch-browser-host (NM v6)     |  | - relay_socket (external UI relay)  |
+----------------------------------+  +-------------------------------------+
             |
+------------+--------------------------------------------------------------+
| Plane 5: Vault Provider Plane (vault-exec-v1 and built-in providers)      |
| Mirrored: local (SQLite) | bitwarden     Live: deadbolt | exec            |
+---------------------------------------------------------------------------+
```

### 2.1 Normative Transport Rules

All socket-based control planes (`agent.sock`, `admin.sock`, and `browser.sock`) use Unix domain stream sockets and compact newline-delimited JSON (NDJSON):

- **Encoding:** Valid UTF-8 without a byte-order mark (`0xEF 0xBB 0xBF`).
- **Framing:** Exactly one compact JSON object per line, terminated by a single LF (`0x0A`). Embedded `\n` or `\r` characters inside a JSON line are forbidden and must be rejected.
- **Line size limits:** Inbound requests are capped at `64 KiB` (`65536` bytes, excluding the trailing newline). Outbound RPC responses are capped at `16 MiB` (`16777216` bytes). Oversized frames fail closed without parsing.
- **Optional listeners:** Only `agent.sock` and `admin.sock` are required for a minimal broker. `browser_socket`, `ssh_agent_socket`, `reverse_proxy_addr`, and `forward_proxy_addr` are optional and bind only when configured.
- **Socket safety:** Clients verifying sockets in shared temporary directories (`/tmp`, `/private/tmp`), or connecting to `admin.sock`, verify socket ownership before sending requests.

## 3. Core Data Model and Unified Addressing

### 3.1 Capability Verbs (`CapVerb`)

`CapVerb` is a closed, protocol-neutral set of 10 action classes serialized in canonical `snake_case`. Holding one verb never implies another:

| Verb | Meaning |
| --- | --- |
| `discover` | Inspect value-free catalog, item, or origin metadata |
| `http` | Proxy, inject credentials into, or sign outbound HTTP(S) requests |
| `exec` | Inject ephemeral environment variables or stdin into one child command |
| `ssh` | Sign OpenSSH login or `SSHSIG` challenges |
| `browser_fill` | Fill a verified web form on an exact origin |
| `browser_passkey` | Sign a WebAuthn assertion inside the broker |
| `browser_capture` | Store a blind browser-captured secret in session memory |
| `browser_session` | Read allowlisted session cookies from a registered browser host |
| `generate` | Generate a password, secret, or email alias inside the broker |
| `reveal` | Explicitly disclose a secret value to a caller (denied by default) |

### 3.2 Authentication Schemes (`AuthScheme`)

Protocol-specific and vendor-specific HTTP authentication mechanisms live in an extensible `auth_scheme` field on `http` capabilities rather than in `CapVerb`.

Twelve built-in schemes have fixed canonical names:

- `none`
- `bearer`
- `header`
- `basic`
- `placeholder_swap`
- `aws.sigv4`
- `oci.rsa_sha256`
- `github.app`
- `oauth2.client_credentials`
- `oauth2.authorization_code`
- `tailscale.oauth`
- `mtls`

Custom schemes allow third-party extensions without changing `CapVerb` or breaking wire compatibility. A custom scheme name must satisfy all of the following rules:

- Length between `1` and `64` ASCII bytes inclusive.
- One or more non-empty `.`-separated segments.
- Every segment byte matches `[a-z0-9_-]`.
- Must not collide with any built-in scheme name.

### 3.3 Capability Identifier (`CapId`)

Every named capability uses a hierarchical `CapId` addressed as `cap:<id>` (for example `cap:anthropic.api` or `cap:cloudflare.dns.write`):

- Length between `1` and `128` ASCII bytes inclusive.
- One or more non-empty `.`-separated segments.
- Every segment byte matches `[a-z0-9_-]`.

### 3.4 Decision Codes (`DecisionCode`)

Broker responses and audit records share a typed `DecisionCode` enum serialized in `snake_case`. Eleven codes are emitted by conforming brokers:

| Code | Meaning |
| --- | --- |
| `ok` | Request authorized and completed |
| `no_capability` | No matching capability exists in the catalog |
| `needs_approval` | Hardware-signed approval is required before proceeding |
| `denied` | Request was rejected by policy or by an approver |
| `path_denied` | Target HTTP path or method is blocked by policy |
| `origin_mismatch` | Page, frame, or form-action origin failed exact validation |
| `expired` | Lease or pending approval expired |
| `reauth_required` | Upstream session expired and requires re-authentication |
| `lease_revoked` | Lease was revoked |
| `broker_down` | Broker is unreachable or unavailable |
| `forbidden` | Caller is not permitted to use the broker (for example a tainted descendant of `latch run` or a disallowed socket operation) |

Clients must also support a twelfth deserialization fallback, `unknown`, for forward compatibility when a newer broker emits an unrecognized code. A broker must never emit `unknown`, and an audit ledger must reject `unknown` during both append and verification.

Human-readable CLI errors follow the single-line prefix convention:

```text
latch: <code> (<detail>; request_id=<id>): <guidance>
```

### 3.5 Unified Secret URI Addressing (`latch://` and `deadbolt://`)

Vault items are addressed through a unified URI grammar that supports both `latch://` and Deadbolt-compatible `deadbolt://` references:

```text
latch://[<vault>/]<item>/<field>
deadbolt://[<vault>/]<item>/<field>
```

Parsing and validation rules:

- Maximum length is `4096` bytes after surrounding whitespace is trimmed. Control characters are forbidden before and after decoding.
- Each `/`-separated segment is percent-decoded (`%2F` decodes to `/`, `%25` decodes to `%`). Decoded segments must be valid UTF-8, non-empty after trimming, and free of control characters.
- Two segments form `<item>/<field>` (omitting `<vault>`); three segments form `<vault>/<item>/<field>`. Any other segment count is rejected.
- Canonical field selectors are `username`, `password`, `totp`, and `field:<name>`.
- Under `deadbolt://`, `otp` is accepted as an alias for `totp`, and a bare custom field name is accepted and normalized to `field:<name>`.
- Custom field names starting with `latch.` (case-insensitive after trimming) are reserved broker metadata and are never addressable.

Item and vault resolution rules:

1. **Vault routing:** Under `latch://`, an explicit `<vault>` must match a registered Latch vault ID; omitting `<vault>` targets the configured default vault. Under `deadbolt://`, an explicit `<vault>` that matches a registered Latch vault ID routes to that provider; otherwise, if exactly one `deadbolt` provider is registered, the URI routes to it with `<vault>` forwarded as the Deadbolt vault name (or Deadbolt's default vault when omitted). If no `deadbolt` provider is registered, a vault-less `deadbolt://` URI falls back to the default vault. If multiple `deadbolt` providers are registered, callers must specify a Latch vault ID explicitly.
2. **Item matching:** An exact `item_id` match wins immediately. Otherwise, the broker gathers all items whose `item_id` begins with `<item>` (case-insensitive ASCII prefix when `<item>` is at least 8 characters, or at least 4 ASCII hex digits) together with all items whose trimmed title equals `<item>` case-insensitively. Exactly one candidate resolves; zero candidates return `not_found`, and two or more fail closed as ambiguous so a short ID prefix can never silently shadow a title.
3. **Service-credential exclusion:** Items bound to a static `[[capabilities]]` entry or an `[[alias_providers]]` entry are service credentials. URI references to service credentials fail closed with `forbidden`, preserving capability confinement.

## 4. Plane 1: Broker Isolation, Policy, and Audit (`audit-v1`)

Schema: [`schemas/v1/audit-v1.schema.json`](../schemas/v1/audit-v1.schema.json)

### 4.1 Kernel Peer Credentials

Every Unix socket listener queries the OS kernel for caller identity on accept:

- **macOS:** `LOCAL_PEERCRED`, `LOCAL_PEERPID`, and `LOCAL_PEERTOKEN`.
- **Linux:** `SO_PEERCRED`.

Each socket class (`agent.sock`, `admin.sock`, `browser.sock`, `ssh-agent.sock`) enforces its own UID allowlist. When an allowlist is empty, only the daemon's own UID is permitted.

### 4.2 Process-Tree Taint

To prevent a command that received an ephemeral secret or run proxy route from calling back into `latchd` on a single-user machine, the broker tracks tainted process trees:

1. Run authority belongs to the control connection on `agent.sock` that called `run_open`.
2. Before spawning the child command, the runner sends `run_begin` on that control connection. `latchd` records the runner's kernel-verified `(pid, start_time_us)` in a UID-partitioned `TaintTable`.
3. On Linux, the runner enables `prctl(PR_SET_CHILD_SUBREAPER, 1)` before spawning the child so double-forked orphans reparent to the tainted runner instead of escaping to PID 1.
4. On every subsequent request from a UID with active runs (except read-only `status`), `latchd` walks caller ancestry up to `64` hops (`MAX_ANCESTRY_HOPS`) outside the table lock. Any caller descending from a tainted `(pid, start_time_us)`, or whose ancestry cannot be verified, is rejected with `forbidden`. Matching `start_time_us` blocks PID-reuse escapes.
5. Sending `run_close` or closing the control connection immediately revokes the run grant and removes the taint entry.

### 4.3 Monotonic Leases and Policy Evaluation

- Capability leases carry opaque 256-bit constant-time tokens, monotonic TTL expiration (immune to wall-clock jumps), optional use counters, parent-child attenuation, cascading revocation, and per-caller denial cooldowns.
- Static capabilities (`[[capabilities]]`) and dynamic rules (vault browser fill, ad-hoc routes, dynamic exec) live in separated policy tables so runtime rules cannot overwrite administrator-declared static capabilities.
- Environment injection enforces configurable `[daemon].blocked_env_prefixes` (defaulting to `LD_`, `DYLD_`, `LATCH_`, `PATH`, `IFS`, `BASH_ENV`, `NODE_OPTIONS`, and `PYTHONPATH`).

### 4.4 Frozen Hash-Chained Audit Ledger (`audit-v1`)

Every policy decision writes one value-free JSONL record to the audit log. Records never contain secret values or HTTP request bodies.

The `AuditEvent` JSON object is frozen in declaration order:

```json
{
  "seq": 1,
  "timestamp_unix": 1765410000,
  "thread_id": "sess-1",
  "caller_uid": 1000,
  "session_id": "sess-1",
  "cap_id": "cloudflare.dns.write",
  "dest_host": "api.cloudflare.com",
  "method": "POST",
  "path_template": "/client/v4/zones/*/dns_records",
  "header_slot": "Authorization",
  "decision": "ok",
  "lease_id": "lease_000001",
  "approving_key_id": "doBaY6aYDBgHVCShPzJ3LQ"
}
```

Optional fields (`dest_host`, `method`, `path_template`, `header_slot`, `lease_id`, `approving_key_id`) are omitted when absent. The `thread_id` field name is retained permanently in `audit-v1` so historical ledgers verify identically across versions.

Each stored JSONL line flattens `AuditEvent` with `prev_hash` and `entry_hash`:

- **Genesis hash:** `0000000000000000000000000000000000000000000000000000000000000000` (64 ASCII zeros).
- **Entry hash derivation:**
  ```text
  entry_hash = lowercase_hex(SHA-256("latch-audit-v1\0" || prev_hash || "\0" || compact_event_json))
  ```
- **Sequence monotonicity:** `seq` starts at `1` and increments by `1` per line.
- **External head anchor:** After syncing each appended line, the broker atomically updates a separate head-anchor file (`<seq>:<head_hash>\n`) using a unique sibling temporary file (`O_CREAT | O_EXCL`), `fsync`, and `rename`. Verification checks the full chain from genesis and matches the final `(seq, entry_hash)` against the anchor to detect truncation, deletion, insertion, or tampering. When opening an existing ledger at daemon startup, a single-entry-ahead crash between log sync and anchor rename is recovered cleanly by rewriting the anchor; a gap of two or more entries fails closed.

## 5. Plane 2: Agent Protocol (`agent-v1`)

Schema: [`schemas/v1/agent-v1.schema.json`](../schemas/v1/agent-v1.schema.json)

### 5.1 Envelope and Session Precedence

Every request on `agent.sock` uses one uniform envelope:

```json
{"v":1,"id":"req-1","session_id":"sess-abc","op":"catalog"}
```

Every reply carries the matching `id` and a `DecisionCode`:

```json
{"v":1,"id":"req-1","code":"ok","payload":{"kind":"catalog","entries":[]}}
```

Optional response fields are `request_id` (populated on `needs_approval`), `message` (diagnostic detail), and `payload` (tagged by `kind`).

Clients determine `session_id` in this strict precedence order:

1. Explicit `--session-id` flag or `LATCH_SESSION_ID` environment variable.
2. The first non-blank environment variable listed in comma-separated `LATCH_SESSION_ENV_VARS`. When `LATCH_SESSION_ENV_VARS` is unset or blank, it defaults to `SESSION_ID`.
3. A local process fallback (`cli-<parent_pid>` for `latch` so commands in one shell share a session, or `helper-<pid>` for standalone helpers).

### 5.2 Operations Overview

| Operation (`op`) | Purpose |
| --- | --- |
| `catalog` | List value-free `CatalogEntry` definitions |
| `status` | Report lock state, active lease count, proxy addresses, SSH socket, CA PEM, and last sync time |
| `list_vault_items` | List value-free `VaultItemListEntry` metadata (optional `query`, `refresh`) |
| `list_origin_logins` | List value-free login summaries matching an HTTPS origin |
| `request_approval` | Request an attenuated capability lease (`cap_id`, `verb`, `purpose`, optional `host`, `methods`, `ttl_secs`, `max_uses`) |
| `wait_approval` | Block up to `timeout_secs` waiting for `request_id` |
| `lease_status` | Inspect active leases for the session (optional `lease_id`) |
| `session_revoke` | Unit operation revoking every active lease owned by the envelope's `session_id` |
| `reauth` | Initiate upstream cookie or session re-authentication for `cap_id` |
| `run_open` / `run_begin` / `run_close` | Open a daemon-owned run grant, register caller taint, and close the run |
| `inject_prepare` | Authorize and resolve `latch://` / `deadbolt://` references for template rendering |
| `credential_helper` | Resolve a single non-service login for Git or Docker credential helpers |
| `browser_fill` | Trigger a push-mode browser sign-in ceremony |
| `capture_list` / `capture_drop` / `capture_save` / `capture_save_with_meta` | Inspect, drop, or persist session-owned blind captures (with optional public companion metadata) |
| `generate_login` / `generate_secret` / `generate_alias` / `list_generate_providers` | Generate credentials and email aliases inside the broker without returning secret values |

### 5.3 Run Lifecycle and Facade Modes (`run_open`, `run_begin`, `run_close`)

`run_open`, `run_begin`, and `run_close` execute on a single persistent `agent.sock` connection held open for the lifetime of the child process:

1. `run_open` returns `RunOpenedPayload` containing `run_id`, effective `mode` (`auto`, `base_url`, or `forward_proxy`), value-free `env` (placeholders, base URLs, proxy variables), optional `proxy_url`, optional `ca_cert_pem`, optional zeroized `exec_env` (for direct env/stdin release), and `lease_ids`.
2. `run_begin` registers the control connection's kernel-verified peer PID as the taint root before the child is spawned.
3. `run_close` (or closing the control connection on normal exit or crash) revokes the run grant and removes the taint entry immediately.

Four delivery facades ride this lifecycle:

- **Base-URL reverse proxy (`base_url`, default under `auto` when every route declares `base_url_env`):** The broker creates a `RunProxyGrant` scoped to `/_run/<token>/<prefix>`, mints a per-run format-preserving placeholder for the capability's `env_var`, and sets `<base_url_env>` to the loopback reverse-proxy URL. On outbound requests, the proxy verifies the grant, swaps or signs authentication headers (including AWS SigV4, OCI RSA-SHA256, GitHub App, OAuth 2.1, and Tailscale OAuth), enforces dial-time SSRF checks, blocks outbound secret leaks, and redacts leaked tokens from streaming responses.
- **Forward HTTPS MITM proxy (`forward_proxy`, selected via `--proxy` or when a route lacks `base_url_env`):** The broker binds a `RunProxyGrant` on the forward proxy and returns `proxy_url` and `ca_cert_pem`. The runner writes a `0600` combined CA bundle (system roots plus the session CA so tunnelled non-MITM hosts stay trusted) and a `0600` session-CA-only file for additive runtimes, removes both on exit, and sets `HTTPS_PROXY`, `https_proxy`, `HTTP_PROXY`, `http_proxy`, `NO_PROXY`/`no_proxy` (merging `127.0.0.1,localhost,::1`), `NODE_USE_ENV_PROXY=1`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `AWS_CA_BUNDLE`, `GIT_SSL_CAINFO`, `CARGO_HTTP_CAINFO`, `NODE_EXTRA_CA_CERTS`, and `DENO_CERT`. HTTP `CONNECT` validates the run grant without debiting a lease use; each decrypted inner HTTP request is authorized and debited once.
- **Ad-hoc per-run routes (`adhoc_routes`):** Clients may specify ephemeral Deadbolt-compatible routes (`alias`, `upstream_url`, `auth_scheme`, `secret_ref`, optional `header_name`, `env_var`, `base_url_env`, `methods`, `path_prefixes`, `path_globs`, AWS SigV4 fields, `max_body_bytes`) without pre-declaring static capabilities in `latch.toml`. Ad-hoc routes are gated by `[daemon].default_adhoc_route_tier` (default `signed_approval`) with service-credential exclusion and origin checks.
- **Direct env and stdin injection:** `run_open` supports `env_refs` (`VAR=latch://...` or `deadbolt://...`), single-field vault item release (`item_id`, `field`, optional `vault_id`), blind capture release (`capture_id`), and single `exec` capability delivery on `stdin`. Released values travel inside zeroized `exec_env` alongside `scrub_values` so the runner masks leaked values from child stdout and stderr.

### 5.4 Template Injection (`inject_prepare`)

`inject_prepare` authorizes and resolves a list of `latch://` or `deadbolt://` references for rendering a template:

- `output_path` is either `"-"` for stdout or an absolute file path. Decoding also accepts `/dev/stdout` and normalizes it to `"-"`. Relative paths and control characters are rejected.
- `inject_prepare` is gated by `CapVerb::Reveal` and `[daemon].default_inject_file_tier` (enforcing a floor of `signed_approval` unless set to `deny`).
- **Responsibility split:** The broker validates policy, obtains any required hardware approval bound to the canonical target and reference identities, records the audit event, and authorizes disclosure of `RedactedInjectValues` to the caller over `agent.sock`. The client (`latch inject`) owns template parsing (`{{ latch://... }}` and `{{ deadbolt://... }}`), rendering, and atomic file output. For file targets, the client rejects symlinks, writes a sibling temporary file with `O_CREAT | O_EXCL | O_NOFOLLOW` at mode `0600`, fsyncs file and parent directory, renames atomically, and records `(dev, ino, mtime, sha256)` under a lockfile (`injected.json`) so manual edits are never overwritten without `--force`.

### 5.5 Standard Credential Helpers (`credential_helper`)

`credential_helper` serves `git-credential-latch` and `docker-credential-latch`:

- Request fields: `protocol`, `host`, optional `path`, `username`, `wait_timeout_secs`, `lease_token`.
- The broker validates the canonical origin and path, searches mirrored vaults for a single non-service login matching the origin, optional path prefix, and optional username, rejects ambiguous matches or values containing `\n`, `\r`, or `\0`, enforces `CapVerb::Reveal` under `[daemon].default_credential_helper_tier` (default `signed_approval`), and returns `RedactedCredential { username?, secret }`.

### 5.6 Blind Capture, Generation, and Session Revocation

- **Blind captures:** Secrets captured by the browser plane (`capture.submit`) or generated with `generate_secret` remain in broker session memory. Agents inspect metadata with `capture_list`, drop them with `capture_drop`, persist them into a writable vault with `capture_save` (or `capture_save_with_meta` when attaching non-secret companion text fields such as `client_id`, `app_id`, `installation_id`, or `username`), or deliver them to a command with `run_open` (`capture_id`).
- **Broker-side generation:** `generate_login`, `generate_secret`, and `generate_alias` create strong passwords, passphrases, random secrets, and email aliases inside `latchd`. Only value-free metadata (vault item summary, username, alias address, entropy bits, `generation_id`, or `CaptureSummary`) is returned; generated passwords and secrets never enter the agent response. `list_generate_providers` exposes configured alias providers and minimum entropy floors.
- **Session revocation:** `session_revoke` is a unit request (`{"v":1,"id":"...","session_id":"...","op":"session_revoke"}`) that revokes every active lease belonging to the envelope's `session_id` and returns `{"kind":"session_revoked","revoked":<count>}`.

## 6. Plane 3: Browser Protocol (`browser-v1`)

Schema: [`schemas/v1/browser-v1.schema.json`](../schemas/v1/browser-v1.schema.json)

All requests on `browser.sock` use canonical dotted `op` names (`origin.list`, `fill.resolve`, `passkey.sign`, `capture.check`, `capture.submit`, `host.hello`, `login.report`, `session.read_cookies`). Every response that carries a boolean `ok` field must be decoded by inspecting `ok` first: `ok: true` parses only as the operation's success type and `ok: false` parses only as `FillFailureResponse` (`code` in `origin_mismatch`, `not_found`, `locked`, `needs_approval`, `denied`, `forbidden`, `no_totp`, `broker_error`).

### 6.1 Pull Mode (Browser Automation Drivers)

Pull mode serves browser automation drivers such as Playwright, Puppeteer, and CDP or WebDriver BiDi controllers:

- **`origin.list`:** Lists value-free `OriginItemSummary` entries matching `(origin, frame_origin)` with optional `fields` and `rp_id` filters, ranked by `match_kind` (`exact`, `parent`, `sibling`). Carries `vault_id`, public `passkeys` (`credential_id`, `rp_id`), and `requires_approval`.
- **`fill.resolve`:** Resolves requested fields (`username`, `password`, `totp`, `field:<name>`) for `(origin, frame_origin, form_action_origin, item_id, tab_id, nonce)` after strict origin validation and policy/approval verification. Returns zeroized `ResolvedFillValues` and `scrub_values`.
- **`passkey.sign`:** Signs a WebAuthn assertion inside the broker so passkey private keys never cross `browser.sock`.
  - The driver sends `{ v: 1, id, op: "passkey.sign", origin, frame_origin, rp_id, item_id, allow_credential_ids_b64url?, challenge_b64url, user_verification, purpose, session_id, nonce, wait_timeout_secs?, vault_id? }`.
  - The broker verifies `origin == frame_origin`, checks `webauthn_site(rp_id, origin)`, refuses any `rp_id` bound to an enrolled Latch approver key, rejects non-zero stored `sign_count` and non-ES256/P-256 keys, escalates to `signed_approval` whenever `user_verification == "required"`, builds `clientDataJSON` itself, enforces a single-use challenge-bound `BrowserPasskey` lease, signs with ES256 (`UP` always set, `UV` set only after hardware-verified approval, `BE | BS` set for synced vault passkeys), and returns `SignPasskeySuccess` (`credential_id_b64url`, `rp_id`, `client_data_json_b64url`, `authenticator_data_b64url`, `signature_der_b64url`, `user_handle_b64url`, `sign_count`).
- **`capture.check` and `capture.submit`:** `capture.check` returns value-free capture limits (`max_bytes`, `min_bytes`, `ttl_secs`, `available_slots`) for `(origin, frame_origin, session_id)`. `capture.submit` stores a captured secret in session memory and returns only `{ capture_id, origin, byte_len, expires_at }`.

### 6.2 Push Mode (Deadbolt-Compatible `browser fill` Ceremony)

Push mode lets an agent request a browser sign-in (`AgentRequest::BrowserFill` / `latch browser fill`) without learning candidate titles, usernames, or passwords:

1. **Registration (`host.hello`):** A browser host connects to `browser.sock`, sends `{"v":1,"id":"...","op":"host.hello","host_name":"...","capabilities":["browser_fill","browser_session"]}`, and receives `host_id`. The connection stays open full-duplex, and all server calls remain connection-local so no host can answer another host's ceremony.
2. **Preflight (`browser.preflight`):** The broker broadcasts `browser.preflight` (`request_id`, `origin`) to eligible hosts. Each host responds with value-free `BrowserTabCandidate` records (`tab_id`, `status` in `ready | hidden | signed_in | no_sign_in`, `origin`). Exactly one `ready` tab on the exact origin must exist; multiple ready tabs fail closed with `ambiguous_tab`.
3. **Approval and dispatch (`browser.go` / `browser.cancel`):** The broker selects the single matching login, verifies policy and obtains approval, and sends `browser.go` (the only server-pushed frame containing secret `values` and `scrub_values`) to the winning host. If a ceremony is aborted or superseded, the broker sends `browser.cancel`.
4. **Progress reporting (`login.report`):** The host reports progress with `state` (`BrowserFillState`) and optional `reason`. The broker returns one value-free `{ request_id, state, reason? }` object to the agent:
   - **Non-terminal states:** `pending`, `filled`, `submitted`.
   - **Terminal states:**
     - `signed_in`
     - `needs_2fa` (public reasons: `delivered_code`, `app_push`, `passkey`, `totp_missing`)
     - `captcha`
     - `refused` (public reasons: `locked`, `denied`, `expired`, `no_login`, `ambiguous_login`, `no_tab`, `tab_hidden`, `ambiguous_tab`, `already_signed_in`, `origin_mismatch`, `not_sign_in`, `sign_in_off`, `failed`)

### 6.3 Session Cookies (`session.read_cookies`)

A browser host that supplies domain cookies for HTTP session re-authentication advertises `browser_session` in `host.hello`. When re-authentication is triggered, `latchd` sends `session.read_cookies` (`domain`, `allowed_cookie_names`) over that host's `browser.sock` connection and receives zeroized `DomainCookie` entries. If no registered host advertises `browser_session`, the broker may fall back to an optional configured `browser_cookie_socket` speaking the same `session.read_cookies` frame.

### 6.4 Native Messaging v6 Bridge (`dev.latch.browser`)

`latch-browser-host` bridges Chromium and Firefox Native Messaging (4-byte native-endian length prefix + UTF-8 JSON, `<= 64 KiB` inbound, `<= 1 MiB` outbound) onto `browser.sock`:

- **Host name:** Registered as `dev.latch.browser` (distinct from `anomaly.deadbolt.browser` so both hosts coexist cleanly).
- **Protocol compatibility:** Implements Deadbolt Native Messaging protocol v6 (`hello`, `list`, `fill`, `passkey-list`, `passkey-get`, `login`, `login-report`), advertising `["list", "fill", "passkeys", "agent-login"]`.
- **Manifest installation:** `latch-browser-host install-manifest --browser chrome|chromium|brave|edge|firefox|all --extension-id <id>... [--path <abs-binary>] [--dry-run] [--uninstall]` writes per-user manifests atomically at mode `0644`.
  - Chromium-family browsers (Chrome, Chromium, Brave, Edge) take 32-character `a`-`p` extension IDs and write `allowed_origins` (`["chrome-extension://<id>/"]`).
  - Firefox takes add-on IDs (`name@domain` or `{8-4-4-4-12 hex}`) and writes `allowed_extensions`.
  - With `--browser all`, each ID is written only to manifests for its browser family.
- **Caller origin enforcement:** When `LATCH_ALLOWED_EXTENSION_ORIGINS` is set, `latch-browser-host` verifies the browser-supplied caller origin argument against that allowlist before touching `browser.sock`. When `LATCH_ALLOWED_EXTENSION_ORIGINS` is unset, `latch-browser-host` relies on the browser enforcing the installed manifest's `allowed_origins` or `allowed_extensions` allowlist.

## 7. Plane 4: Hardware Approval Protocol (`approval-v1`)

Schema: [`schemas/v1/approval-v1.schema.json`](../schemas/v1/approval-v1.schema.json)

### 7.1 Canonical Payload (`CapabilityApprovalPayload`)

Every approval request is encoded as compact UTF-8 JSON without a BOM, at most `16384` bytes (`MAX_APPROVAL_PAYLOAD_BYTES`), with strict field declaration order and unknown fields rejected:

```json
{
  "v": 1,
  "kind": "capability",
  "nonce": "<32-byte unpadded base64url>",
  "issuedAt": 1765410000,
  "expiresAt": 1765410120,
  "host": {
    "name": "workstation",
    "machineId": "<32-byte unpadded base64url>"
  },
  "brokerKeyId": "<22-char keyId>",
  "user": "alice",
  "callerUid": 1000,
  "sessionId": "sess-abc",
  "capability": {
    "id": "cloudflare.dns.write",
    "verb": "http",
    "target": "https://api.cloudflare.com/client/v4/zones/*/dns_records",
    "methods": ["POST"],
    "leaseTtlSecs": 600,
    "maxUses": 5
  },
  "keyIds": ["<22-char keyId>"]
}
```

Validation invariants:

- `v == 1`, `kind == "capability"`.
- `nonce` and `host.machineId` decode to exactly `32` bytes via unpadded base64url.
- `issuedAt >= 0`, `expiresAt > issuedAt`, and `expiresAt - issuedAt <= 300`.
- `brokerKeyId` and every entry in `keyIds` are valid 22-character key IDs; `keyIds` is non-empty, strictly ascending, and deduplicated.
- `capability.verb` accepts any of the 10 `CapVerb` values as well as `"admin"` for destructive administrative operations on `admin.sock`: profile destruction (`latch.admin.destroy_profile`), backup purge (`latch.admin.purge_backups`), backup prune (`latch.admin.prune_backups`), handover export (`latch.admin.handover_export`), soft deletion of a remote vault item to Trash (`latch.admin.vault_trash` with `methods: ["trash"]`), and permanent deletion of a remote vault item (`latch.admin.vault_purge` with `methods: ["permanent_delete"]`). These operations reuse the existing `approval-v1` and `audit-v1` wire schemas without breaking changes, and `agent-v1` never exposes them.
- `capability.leaseTtlSecs >= 1`, `capability.maxUses >= 1`, and `capability.methods` contains no empty strings.
- Decoding re-serializes the parsed struct and requires byte-for-byte equality with the input bytes.

### 7.2 Domain Separation, Key IDs, and Comparison Codes

- **Domain separation prefix:** `latch-capability-v1\0` (20 bytes).
- **Signed message:** `signed_message = b"latch-capability-v1\0" || canonical_payload_bytes`.
- **WebAuthn challenge:** `challenge = base64url_nopad(SHA-256(signed_message))`.
- **Key ID:** `keyId = base64url_nopad(SHA-256(SPKI_DER)[0..16])` (22 ASCII base64url characters).
- **Comparison code:** Crockford base32 (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`) of the first `50` bits of `SHA-256(SPKI_DER)`, formatted `XXXXX-XXXXX`.
- **Enrolled key storage:** Public key files live in root-owned directories configured via `[daemon].keys_dirs` (default `/etc/latch/keys/<user>`). Each file is named `<keyId>.json` (max `64 KiB`), must match its filename and `SHA-256(SPKI_DER)`, and contains `version: 1`, `keyId`, `alg` (`"es256"` or `"webauthn-es256"`), `publicKey` (unpadded base64url P-256 X.509 SPKI DER), `label`, `securityLevel`, `enrolledAt`, and optional `webauthn` (`rpId`, `origin`, `credentialId`), `synced`, `aaguid`, or `attestationSummary`. Conflicting key definitions for the same `keyId` fail closed.

### 7.3 Verification Rules and Strict Error Precedence

Every broker verifies hardware signatures locally in this exact error order:

```text
unsupported_alg -> unknown_key -> expired -> bad_signature
```

1. **`unsupported_alg`:** `response.alg` is neither `"es256-der"` nor `"webauthn-es256"`.
2. **`unknown_key`:** `response.keyId` is malformed or not present in the verified enrolled keys.
3. **`expired`:** `now >= expiresAt`.
4. **`bad_signature`:** Base64url decoding fails, the response algorithm disagrees with the enrolled key type, or cryptographic verification fails.

Algorithm-specific verification rules:

- **`es256-der`:** Requires an enrolled `alg: "es256"` key with no `webauthn` binding and no `response.webauthn` object. Verifies the ASN.1 DER P-256 ECDSA signature over `b"latch-capability-v1\0" || canonical_payload_bytes`.
- **`webauthn-es256`:** Requires an enrolled `alg: "webauthn-es256"` key with `webauthn` binding (`rpId`, `origin`, `credentialId`) and a `response.webauthn` assertion (`authenticatorData`, `clientDataJSON`). Enforces WebAuthn L3 §7.2:
  - `authenticatorData` is at least `37` bytes.
  - `clientDataJSON` is a JSON object with `type == "webauthn.get"`, `challenge == base64url_nopad(SHA-256(b"latch-capability-v1\0" || canonical_payload_bytes))`, exact `origin == binding.origin`, and `crossOrigin` absent or `false`.
  - `authenticatorData[0..32] == SHA-256(binding.rpId)`.
  - `UP` (`0x01`) and `UV` (`0x04`) flags are both set.
  - `BE` (`0x08`, backup-eligible synced passkey) is rejected unless `allow_synced_passkeys = true` (default `false`).
  - ASN.1 DER P-256 ECDSA signature verifies over `authenticatorData || SHA-256(clientDataJSON)`.

### 7.4 Parallel `[[approvers]]` Fan-Out and NDJSON Transport

`latchd` dispatches pending challenges to all configured `[[approvers]]` (`local_secure_enclave`, `local_fido2`, `relay_socket`, `exec`) in parallel:

```toml
[[approvers]]
kind = "local_secure_enclave"
name = "touch-id"
binary = "/usr/local/bin/latch-se-approver"
key_file = "/Users/alice/.local/share/latch/se-approver.key"

[[approvers]]
kind = "local_fido2"
name = "security-key"

[[approvers]]
kind = "relay_socket"
name = "desktop-relay"
socket = "/run/user/1000/elevation.sock"

[[approvers]]
kind = "exec"
name = "custom-approver"
command = "/usr/local/bin/my-approver"
args = ["--stdio"]
```

The broker verifies every candidate signature outside policy locks, commits the first valid signature using compare-and-swap, and immediately cancels all competing approvers (closing stdio pipes and terminating child processes so modal prompts such as Touch ID dismiss immediately).

Wire exchange (`latch-approval-v1`, NDJSON lines, reply ceiling `256 KiB`):

1. **Broker -> Approver:**
   ```json
   {"type":"request","payload":"<base64url canonical payload>"}
   ```
2. **Approver -> Broker (one line):**
   - Approve:
     ```json
     {"type":"response","decision":"approve","keyId":"<id>","alg":"webauthn-es256","signature":"<b64url>","webauthn":{"authenticatorData":"<b64url>","clientDataJSON":"<b64url>"}}
     ```
   - Deny:
     ```json
     {"type":"response","decision":"deny"}
     ```
   - Cancel (approver unavailable or cannot sign, does not deny the challenge):
     ```json
     {"type":"cancel","reason":"no FIDO2 device found"}
     ```
3. **Broker -> `relay_socket` only (after a `response`):**
   ```json
   {"type":"result","outcome":"approved"}
   ```
   `outcome` is one of `approved`, `denied`, `expired`, `bad_signature`, `too_large`, or `invalid_encoding`. Local stdio helpers (`local_secure_enclave`, `local_fido2`, `exec`) exit after writing their single reply line and do not receive a `result` frame.

### 7.5 Enrollment

- **macOS Touch ID / Secure Enclave (`latch-se-approver enroll`):**
  ```sh
  latch-se-approver enroll [--key-file <path>] [--label <label>] [--reuse-existing] [--json]
  ```
  Run as the interactive user. The helper creates a device-bound P-256 key protected by `.privateKeyUsage` and `.biometryCurrentSet`. It writes the opaque local key atomically with mode `0600`. Use `--reuse-existing` for a key staged by `latch init` or to retry installation. In both cases the helper restores the key, verifies its SPKI and any stored biometric state, and displays the comparison code from §7.2.

  Only the public installer runs through `sudo`. Both processes check that the resolved executable is root-owned and not writable by group or others, and that every ancestor directory is root-owned and not world-writable (group-writable directories are accepted only when protected by the sticky bit, such as `/nix/store`). The installer binds the account to `SUDO_UID`. It accepts at most 8 KiB of JSON with exactly seven fields: `version: 1`, `keyId`, `alg: "es256"`, `publicKey`, `label`, `securityLevel: "secure_enclave"`, and an RFC 3339 `enrolledAt`. It rejects duplicate fields and trailing data. The local blob, biometric state, and comparison code are not part of this document.

  The installer publishes a root-owned `0644` file at `/etc/latch/keys/<user>/<keyId>.json` without replacing existing files. An existing valid file for the same public key is accepted unchanged. The caller verifies the installed key and comparison code. A failed installation leaves the local key available for retry. This narrower installer format does not change the general v1 `KeyFile` schema.

  The [lower-level commands](../native/latch-se-approver/README.md) remain available: `keygen` writes the local file and emits public JSON without installing it, `info` reports public metadata, and `approve` handles the NDJSON protocol in §7.4.
- **FIDO2 / CTAP2 (`latch-approve-fido2 enroll`):**
  ```sh
  latch-approve-fido2 enroll --label "YubiKey" [--rp-id approve.latch.local] [--origin https://approve.latch.local] [--device <path>] [--out <dir-or-file>] [--pin] [--allow-synced]
  ```
  Registers an ES256 credential with `fido2-cred -M`, verifies attestation and user verification with `fido2-cred -V -v es256`, rejects backup-eligible credentials unless `--allow-synced` is passed, and emits `<keyId>.json`.

## 8. Plane 5: Vault Provider Plane (`vault-exec-v1`)

Schema: [`schemas/v1/vault-exec-v1.schema.json`](../schemas/v1/vault-exec-v1.schema.json)

### 8.1 Storage Modes and Neutral Item Model

Vault providers separate secret storage from policy through closed dispatch (`VaultProvider` inside `VaultRegistry`). Every provider declares a `VaultStorageMode`:

- **`Mirrored` (`local`, `bitwarden`):** Decrypted items are stored in Latch's local XAES-256-GCM SQLite store using neutral v2 AAD authentication (`aad_version = 2`, authenticating `vault_id`, `kind`, `browser_fillable`, and opaque `provider_meta` bytes). No two mirrored providers may share one store vault.
  - `local`: Built-in encrypted SQLite vault with no external dependencies.
  - `bitwarden`: Native Bitwarden and Vaultwarden v1/v2 sync client with provider-scoped collection and folder allowlists, plus `admin.sock`-only remote deletion (`vault_delete`) scoped to personal Login and Secure Note items inside `allowed_folder_ids`.
- **`Live` (`deadbolt`, `exec`):** Queried on demand without copying values into Latch's SQLite store. Bulk export (`list_items`, `get_item`) and broker-side writes are refused with `unsupported`.
  - `deadbolt`: Live adapter over a local Deadbolt daemon socket (`daemon.sock`).
  - `exec`: Live adapter over an administrator-configured helper program speaking `vault-exec-v1`.

All providers expose one value-free metadata shape (`NeutralItemMeta`):

| Field | Type | Description |
| --- | --- | --- |
| `item_id` | `string` | Provider-local item identifier |
| `vault_id` | `string` | Registered Latch vault ID |
| `name` | `string` | Human-readable item title |
| `kind` | `login \| secure_note \| secret` | Neutral item classification |
| `revision_date` | `string` | Provider revision timestamp |
| `browser_fillable` | `bool` | Whether the item may participate in browser fill |
| `fields` | `string[]` | Addressable field specs (`username`, `password`, `totp`, `field:<name>`) |
| `uris` | `string[]` | Associated login URIs |
| `provider_meta` | `bytes` | Opaque provider-owned metadata |

Service-credential exclusion (`ServiceCredentialCheck`) runs across both storage modes: mirrored items bound to a static capability or alias provider are refused before their value is read, and live provider resolutions are dropped unseen if the resolved item matches a service credential.

### 8.2 `vault-exec-v1` Helper Contract

An `exec` vault provider executes an administrator-configured binary directly (no shell) with fixed arguments, a cleared environment containing only the minimal passthrough variables (`HOME`, `PATH`, `USER`, `LOGNAME`, `LANG`, `LC_ALL`, `TMPDIR`) when invoked by `latchd`, and `stderr` redirected to `/dev/null`. `ExecProviderConfig::env` is programmatic only in `latch-vault` and is not exposed in `latch.toml`.

The helper reads one compact JSON line from stdin and writes one JSON object to stdout:

- **List value-free metadata:**
  ```json
  {"v":1,"op":"list"}
  ```
  Response:
  ```json
  {"items":[{"id":"i-1","name":"GitHub","kind":"login","revision_date":"2026-01-01T00:00:00Z","browser_fillable":true,"fields":["username","password","totp"],"uris":["https://github.com"]}]}
  ```
  When `kind` is omitted on a list item, the broker treats it as `"secret"`.
- **Resolve one field:**
  ```json
  {"v":1,"op":"resolve","item":"GitHub","field":"password"}
  ```
  Response:
  ```json
  {"value":"...","value_kind":"secret","item_id":"i-1","name":"GitHub"}
  ```
  - `value_kind` is one of `"secret"`, `"totp_seed"`, or `"totp_code"`. When omitted, it defaults to `"totp_seed"` when `field == "totp"` and `"secret"` otherwise.
  - For `"totp_seed"`, the broker derives the current RFC 6238 code and never releases the seed.
  - For `"totp_code"`, the broker verifies that `value` consists of `6` to `10` ASCII digits.
- **Structured error (for any `op`):**
  ```json
  {"error":{"code":"not_found","message":"no such item"}}
  ```
  Recognized error codes include `locked`, `not_found`, `forbidden`, `denied`, `ambiguous`, and `unsupported`.

Runtime safety and path hygiene:

- **Timeout:** `10` seconds per invocation (`DEFAULT_EXEC_TIMEOUT`).
- **Output cap:** `64 KiB` (`65536` bytes) read into a zeroized buffer. If a helper exits non-zero with unreadable output, the broker reports only the exit status and never echoes stdout.
- **Executable and ancestor checks:** Validated at startup and re-verified before **every** invocation. `command` must be an absolute path whose canonical target is a regular, owner-executable file (`mode & 0o100 != 0`), owned by root (`uid 0`) or the daemon UID, and not group- or world-writable (`mode & 0o022 == 0`). Every ancestor directory along both the configured path (protecting symlink hops) and the canonical target must be owned by root or the daemon UID and must not be group- or world-writable unless the sticky bit (`0o1000`) is set.

## 9. Versioning, Stability, and Conformance

### 9.1 Stability Rules (`v1-alpha`)

- Within `v: 1`, wire schemas evolve only through additive, backward-compatible changes (optional fields omitted when absent, new operations, or new decision codes handled via `unknown`).
- Any incompatible wire change requires bumping `v` to `2`.
- `audit-v1` record field order, optional field omission, and `SHA-256` hash derivation are permanently frozen so existing audit ledgers remain verifiable indefinitely.

### 9.2 Conformance Profiles and Tooling

Third-party brokers, browser adapters, hardware approvers, and `exec` vault helpers validate wire interoperability against three artifacts in this repository:

- **JSON Schemas:** [`schemas/v1/`](../schemas/v1/) (`agent-v1.schema.json`, `browser-v1.schema.json`, `approval-v1.schema.json`, `vault-exec-v1.schema.json`, `audit-v1.schema.json`).
- **Golden Test Vectors:** [`spec/v1/vectors/`](../spec/v1/vectors/) covering canonical approval payloads, `es256-der` and `webauthn-es256` signatures, verification error precedence, URI parsing, `audit-v1` hash chains, and `vault-exec-v1` exchanges.
- **Conformance Runner (`latch-conformance`):**

| Conformance Profile | CLI Flag | Scope Verified |
| --- | --- | --- |
| Offline vectors and schemas | `--vectors [--vectors-dir <dir>] [--schemas-dir <dir>]` | Canonical JSON encodings, cryptographic signatures, error precedence, URI grammar, and `audit-v1` chains |
| Schema generation | `--generate-schemas --out <DIR>` | Emits v1 JSON Schema documents (`schemas/v1/`) from `crates/latch-protocol` types |
| Broker | `--target-agent <sock> [--session-id <id>] [--test-cap <cap_id>]` | `agent-v1` framing (`status`, `catalog`, `lease_status`), unsupported-version (`v: 2`) rejection, and optional catalog membership check for `--test-cap` |
| Browser Adapter | `--target-browser <sock>` | `browser-v1` pull-mode `origin.list` cross-origin frame rejection (`origin_mismatch`) and `capture.check` `ok`-discriminated response framing |
| Hardware Approver | `--target-approver <cmd> [--arg <arg>...] --keys-dir <dir> [--now <unix>]` | `approval-v1` NDJSON request handling, rejection of non-canonical and expired payloads, and local `verify_capability` signature verification |
| Exec Vault Provider | `--target-vault-exec <cmd> [--arg <arg>...] [--item <item>] [--field <field>] [--missing-item <item>]` | `vault-exec-v1` `list` by default, plus `resolve` (including `totp_code` format) when `--item` is supplied and structured `not_found` check when `--missing-item` is supplied |

Global `latch-conformance` flags: `--format <text|json>` selects plain-text (`PASS` / `FAIL`, default) or JSON (`{"ok":...}`) output, and `--timeout-secs <N>` sets the overall timeout in seconds for live target probes (default `10`).

## 10. Reference Implementation and Ecosystem

- **Workspace crates (`crates/`):** Reference implementation in Rust with `#![forbid(unsafe_code)]` outside minimal audited platform FFI in `crates/latch-platform`.
- **Example configurations (`examples/`):** Ready-to-copy templates for local minimal setups, OpenAI and Anthropic proxies, GitHub App and AWS SigV4 signers, Bitwarden sync, live Deadbolt and `exec` vaults (including a reference POSIX `/bin/sh` `vault-exec-v1` helper), and FIDO2 approvals.
- **Security and threat model:** See [docs/THREAT-MODEL.md](THREAT-MODEL.md) and [SECURITY.md](../SECURITY.md).
- **Contributing and schema parity:** See [CONTRIBUTING.md](../CONTRIBUTING.md).
