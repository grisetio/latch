# Latch Threat Model

This document defines the security boundaries, trust assumptions, mitigations, and residual risks enforced by `latch`.

## 1. Security Goals

1. **Zero secret material in agent context:** Agents receive capability leases and value-free metadata, never raw API keys, passwords, passkey private keys, or TOTP seeds unless an explicit, audited `reveal` capability is granted.
2. **Hardware-signed escalation:** Minting or widening a capability lease that requires approval must be authorized by an enrolled P-256 hardware key (`es256-der`) or a device-bound WebAuthn passkey (`webauthn-es256`) signing `latch-capability-v1\0 || canonical_payload`.
3. **Strict transport and target confinement:** Secret injection is bound to exact `(scheme, host, port)`, canonical HTTP paths, and explicit header or body slots.
4. **Caller and process-tree isolation:** Kernel peer credentials separate OS users and socket classes, and process-tree taint stops secret-bearing child processes from calling back into `latchd`.
5. **Offline resilience without plaintext at rest:** Mirrored local vaults and offline backups are authenticated-encrypted at rest with XAES-256-GCM. Live external vaults are never copied to Latch's SQLite store.
6. **Tamper-evident accountability:** Every policy evaluation and capability decision is appended to a JSONL audit log chained with SHA-256 hashes and anchored externally, without ever logging secret values or HTTP request bodies.

## 2. Threat Actors and Attack Surfaces

### Compromised or Prompt-Injected Agent

- **Goal:** Exfiltrate raw secrets, pivot a narrow capability to mint persistent credentials, or abuse a browser session to submit credentials to an attacker-controlled origin.
- **Mitigations:**
  - Separate Unix sockets (`agent.sock`, `browser.sock`, `admin.sock`, and `ssh-agent.sock`) enforce per-socket UID allowlists through kernel peer credentials (`LOCAL_PEERCRED`, `LOCAL_PEERPID`, and `LOCAL_PEERTOKEN` on macOS; `SO_PEERCRED` on Linux). Optional listeners bind only when configured.
  - The agent plane is CLI-only (`agent.sock` via `latch`). Core `latch` exposes no MCP server.
  - `CapVerb` permissions are protocol-neutral and never imply one another (`http` never implies `reveal` or `exec`). Vendor and protocol signers live in `auth_scheme` on `http` capabilities.
  - The canonical HTTP matcher rejects path traversal (`..`, `%2e`, `%2f`, `\`, `%5c`), matrix parameters (`;`), double percent-encoding (`%25`), fragments (`#`), and method-override headers (`X-HTTP-Method-Override`, `X-Method-Override`, `X-Http-Method`).
  - A built-in denylist blocks credential-minting endpoints such as `POST /user/keys`, `POST /user/gpg_keys`, and `iam:CreateAccessKey` unless explicitly overridden in policy.
  - `browser.sock` binds requests to an exact `(scheme, host, port)` origin. `origin`, `frame_origin`, and `form_action_origin` must all match and use HTTPS, with loopback HTTP allowed only under explicit test configuration.
  - `session_revoke` and cascading child-attenuation revocation take effect immediately.

### Process-Tree Taint and Secret-Bearing Child Processes

- **Goal:** A child process spawned by `latch run` with injected secrets or a per-run HTTP proxy tries to connect back to `agent.sock` or `browser.sock` to query metadata, request further leases, or widen its own access.
- **Mitigations:**
  - Run authority belongs to the control connection that called `RunOpen`. Before spawning the child, `latch run` calls `RunBegin`. `latchd` reads the caller's kernel-verified peer PID, queries its `(pid, start_time_us)` `ProcessIdentity`, and registers it in `TaintTable`.
  - `TaintTable` is partitioned by caller UID and fails closed. When any active run exists for a caller's UID, `latchd` walks the caller's process ancestry up to `MAX_ANCESTRY_HOPS` (`64` hops) outside the table lock. Any caller descending from a tainted `(pid, start_time_us)` ancestor is rejected with `forbidden` (except read-only `status`). Any `Indeterminate` lookup (unavailable peer PID, inconsistent PID, unreadable process table, or poisoned lock) also fails closed with `forbidden`.
  - Matching `start_time_us` alongside PID blocks PID-reuse escapes.
  - Calling `RunClose` or closing the control connection immediately revokes the run grant and removes its taint entry.
  - On Linux, `latch run` enables `prctl(PR_SET_CHILD_SUBREAPER, 1)` (`enable_child_subreaper`) so orphaned double-forked descendants reparent to the tainted runner instead of PID 1.
- **Residual risks:**
  - On macOS, the kernel provides no `PR_SET_CHILD_SUBREAPER` equivalent. A child process that double-forks and calls `setsid` can reparent to PID 1 (`launchd`) and escape ancestry walking.
  - A child that inherits an open file descriptor to a pre-existing broker socket would bypass fresh connection peer checks. Sockets are opened close-on-exec, and workloads that require hard OS isolation should run under a separate UID with explicit socket allowlists.

### Daemon-Side Passkey Signing (`passkey.sign`)

- **Goal:** Extract a WebAuthn passkey private key through a compromised browser host, sign an assertion for an attacker-controlled origin or relying party, forge a Latch hardware approval assertion, or replay an approved signing lease against a different challenge.
- **Mitigations:**
  - Passkey private keys (`private_key_pkcs8`) never leave `latchd` and never cross `browser.sock`. `latchd` signs every `passkey.sign` assertion inside the broker.
  - `latchd` validates `origin == frame_origin`, canonical origin formatting, and `webauthn_site(rp_id, origin)`. It refuses any `rp_id` bound to an enrolled Latch hardware approver key so a browser session can never ask `latchd` to sign an assertion for its own approval relying party.
  - `latchd` builds `clientDataJSON` itself from the validated `origin` and `challenge_b64url`.
  - Every signing operation requires a single-use (`default_max_uses = 1`) `BrowserPasskey` lease bound by `PasskeySignBinding` to `(origin, rp_id, item_id, credential_id, SHA-256(challenge), nonce)`. When `user_verification == "required"`, the tier is forced to `signed_approval`.
  - After any asynchronous approval wait, `latchd` re-reads configuration, enrolled approver keys, the vault item, and the challenge. No decrypted private key survives across a prompt.
  - The authenticator `UV` (User Verified) flag is set only when the lease carries a hardware-verified `approved_by_key_id`. Synced vault passkeys set `BE | BS`.
  - `latchd` fails closed on non-zero stored `sign_count`, non-ES256 or non-P-256 keys, and ambiguous multi-passkey matches, because it does not write incremented signature counters back to remote vaults.

### Per-Run HTTP Proxy Grants (`RunProxyGrant`)

- **Goal:** Use another run's proxy route, burn lease uses through unauthenticated `CONNECT` probes, extract a raw API key from process environment variables, or intercept unrelated HTTPS traffic outside allowlisted hosts.
- **Mitigations:**
  - `RunOpen` mints a random 256-bit per-run token and stores only its SHA-256 digest (`run_token_sha256`) inside `RunProxyGrant`, bound to `run_id`, `session_id`, and `caller_uid`.
  - In base-URL reverse proxy mode, requests arrive at `/_run/<token>/<prefix>` carrying a format-preserving `EphemeralPlaceholder` matched in constant time against `placeholder_sha256`. The underlying credential never enters the child's environment.
  - In forward HTTPS MITM mode (`latch run --proxy`), `HTTPS_PROXY` embeds the per-run token. `CONNECT` validates the `RunProxyGrant` without debiting a capability lease use. Each decrypted inner HTTP request is authorized and debited once against the bound route policy.
  - `latch run --proxy` writes two `0600` files and removes both when the run exits: a combined CA bundle (`system roots + SessionCa`) so non-MITM tunnelled hosts stay verified against OS trust roots, and a `SessionCa`-only file for additive runtimes (`NODE_EXTRA_CA_CERTS`, `DENO_CERT`).
  - Revoking a run drops its `watch::Sender` lifetime channel, closing active tunnels immediately.
  - Dial-time SSRF protection blocks cloud metadata, loopback, link-local, and private ranges unless a capability explicitly sets `allow_private_ip` for tailnet or LAN routes. Outbound request bodies (default 16 MiB, configurable up to 512 MiB) are scanned for secret leaks. Responses pass through chunk-safe streaming redaction with `Accept-Encoding: identity` enforced.
- **Client compatibility matrix and residual risk:**
  - Clients that honor standard environment CA variables (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `AWS_CA_BUNDLE`, `GIT_SSL_CAINFO`, `CARGO_HTTP_CAINFO`, `NODE_EXTRA_CA_CERTS`, `DENO_CERT`) work in forward-MITM mode.
  - Clients that pin server certificates or ignore environment CA bundles (for example Go binaries using macOS Security.framework or Rust binaries compiled only with `webpki-roots`) fail TLS verification under forward MITM and should use base-URL reverse proxy mode instead.

### Ad-Hoc Routes (`--broker --route`) and File Injection (`latch inject`)

- **Goal:** Redirect a service credential to an attacker-controlled upstream host via an ad-hoc route, trick `latch inject` into overwriting arbitrary files through a symlink, or silently clobber user edits.
- **Mitigations:**
  - Ad-hoc routes default to `[daemon].default_adhoc_route_tier = "signed_approval"`. They resolve `latch://` and `deadbolt://` references with `ServiceCredentialCheck` enabled, excluding every vault item bound to a static capability or alias provider. Each route enforces strict upstream host matching, canonical HTTP path and method rules, dial-time SSRF checks, outbound leak scanning, and response redaction.
  - `latch inject` resolves references through `InjectPrepare`, gated by `[daemon].default_inject_file_tier = "signed_approval"` (clamped to at least `signed_approval` in the daemon). Each authorization issues a single-use `Reveal` lease bound to the canonical output path and sorted item identities.
  - The CLI canonicalizes relative output paths before calling the daemon, while the `agent-v1` wire type and `latchd` reject relative paths. For file outputs, the CLI opens and writes with `O_NOFOLLOW` at mode `0600` via an atomic temp-file rename. Before replacing an existing file, it checks the recorded inode, mtime, and content hash so symlink swaps and manual edits fail closed.
- **Residual risk:** An injected file stores plaintext secrets on disk at mode `0600` until removed, making it readable by any other process running under the same OS UID.

### Blind Capture and Browser Approvals

- An unlocked broker accepts captures from matching page and frame origins on `browser.sock`. Each value is bound to the peer UID and session for ten minutes and up to 32 deliveries. Locking, dropping the capture, or revoking the session clears it. Lists and audits omit values. During delivery, the trusted CLI and child process receive plaintext, so an untrusted program or another client with the same UID and session can disclose it. Delivery and create-only Secure Note saves default to `auto` and can independently require a signature or be denied. Saved notes survive capture removal.
- Setting `default_browser_fill_tier = "auto"` skips the human check for eligible dynamic login fills, increasing exposure to a compromised browser or agent. Dynamic passkeys still require `signed_approval` unless the item explicitly sets `latch.approval_tier = auto` and the caller does not request `user_verification = "required"`.
- Push-mode `latch browser fill` keeps candidate titles, usernames, and values hidden from the agent. `latchd` dispatches `browser.preflight` and `browser.go` over connection-local channels on `browser.sock` so no browser host can answer another host's ceremony. The broker returns only value-free status states (`pending`, `filled`, `submitted`, `signed_in`, `needs_2fa`, `captcha`, `refused`).

### Dynamic Vault Execution

- `latch run --item <ITEM_ID> [--vault <VAULT_ID>] [--field <FIELD>] (--stdin | --env <VAR>) -- <cmd...>` delivers one field of an unbound vault item to that command for one run. The field defaults to `password` for a Login, the single usable field for a Secure Note, or an explicit `username`, `totp`, or `field:<name>`. The agent sees only the child's masked output.
- `latch items [QUERY] [--refresh]` lists only value-free metadata: item ID, name, kind, field labels, URI hosts, approval tier, and revision date. Text from the vault is made terminal-safe before printing.
- Only Logins and Secure Notes that no static capability or alias provider references are eligible. Service credentials stay hidden from `latch items` and are refused by `--item`, `--env`, `--route`, and `inject`.
- `[daemon].default_vault_exec_tier` sets the approval floor and defaults to `signed_approval`. A per-item `latch.approval_tier` custom field can raise it to `signed_approval` or `deny` but never lower it. Unrecognized values count as `signed_approval`, or `deny` when the floor is `deny`. Changing an item's effective tier revokes its outstanding leases and cancels pending approvals.
- Custom fields named `latch.*` are policy metadata, never listed, and refused as delivery targets.
- Environment variable names that alter program loading or execution (`blocked_env_prefixes`, defaulting to `LD_`, `DYLD_`, `LATCH_`, `PATH`, `IFS`, `BASH_ENV`, `NODE_OPTIONS`, `PYTHONPATH`) are refused.
- Password, TOTP, and custom field values are masked in the child's stdout and stderr; usernames are delivered unmasked. TOTP codes are computed at delivery after waiting out the tail of an expiring window.
- `latch run --item` and `latch run --capture` forward only a lease passed explicitly with `--lease`, ignoring ambient `LATCH_LEASE_TOKEN`, and strip `LATCH_LEASE_TOKEN` from every child environment.

### Blind Credential and Alias Generation

- `latchd` generates passwords, secrets, and usernames internally. Passwords and EFF Large Wordlist passphrases must reach 80 bits of exact entropy from uniform sampling, and random-byte secrets require at least 16 bytes (128 bits). Requests below the floor fail before generation.
- Responses and audit entries carry no generated value. `generate_login` saves straight to the vault and returns metadata; `generate_secret` and `generate_login --capture` return only a capture ID. Generated passwords join `SecretRegistry` for proxy and exec output redaction.
- Alias providers are declarative presets (`duckduckgo`, `simplelogin`, `addy`, `firefox_relay`, `fastmail`), a templated `http` request, or offline `plus_address` and `catchall`. Outbound provider requests require HTTPS through the proxy's dial-time SSRF check with a 10-second deadline and a 64 KiB response cap. The returned email alias address must land in the provider's `allowed_domains` and must not contain any 8-byte slice of the API token.
- Provider API tokens live only in vault items (never `latch.toml`), are bound as service credentials, and join `SecretRegistry`.
- Generating a login for an origin that already has a fillable Login escalates `auto` to `signed_approval`. Approvals are single-use and bound to a hash of the target and generation options. Per-session caps, rolling hourly UID quotas, and per-provider rate limits apply before calling external providers.

### Remote Vault Item Deletion (`latch vault delete`)

- **Goal:** Prevent a compromised or prompt-injected agent from deleting credentials, spoofing approval prompts through agent-authored item names, deleting personal logins outside `allowed_folder_ids` or shared organization items, replaying a Trash approval to perform permanent deletion, or exploiting the window between removing a `deny` capability and deleting the underlying item.
- **Mitigations:**
  - Remote deletion (`AdminRequest::VaultDelete`) is served strictly on `admin.sock`, never on `agent.sock`, and never under `auto`. Every delete uses the `"admin"` approval verb with a mandatory, single-use, hardware-signed approval. `latch.admin.vault_trash` (`methods: ["trash"]`) moves the item to Trash, and `latch.admin.vault_purge` (`methods: ["permanent_delete"]`) executes `--permanent`. Separate capability IDs and methods prevent a Trash approval from replaying as permanent deletion.
  - `latchd` owns both preflight and approval target synthesis. Generic `AdminRequest::RequestAdminApproval` rejects `TrashVaultItem` and `PurgeVaultItem` (`requires_daemon_target()`), so callers cannot supply spoofed target text. Within the 96-character display budget for Touch ID in `latch-se-approver`, the synthesized target places the mode (`TRASH` or `PURGE`), exact item UUID, sanitized item name, and kind ahead of truncation. The full signed payload also binds folder, revision, and binding metadata.
  - Scope is restricted strictly to personal items (`organization_id == None`, `collection_ids` empty) that are raw Login (type 1) or Secure Note (type 2) items inside `allowed_folder_ids` with `reprompt == 0`. Items included only through `include_personal_logins` outside `allowed_folder_ids`, unfoldered items, organization or collection items, and Cards, Identities, or SSH keys are refused. Cipher IDs are validated (`validate_cipher_id`) before URL construction so path characters cannot reach upstream endpoints.
  - Items referenced by active capabilities, `PendingOnboarding` capabilities, or alias providers are hard-refused. Static capabilities configured with `approval_tier = "deny"` act as tombstones: deletion is refused by default and allowed only with `--retire-denied`. Declarative hosts can quarantine a capability as `deny`, delete the item, and then remove the config entry without exposing the retiring item to dynamic execution.
  - After approval, `latchd` acquires the `vault_writes` lock and re-validates the target against a fresh strict `GET /api/sync` (`sync_strict`, which rejects responses missing a `ciphers` array) to defeat TOCTOU drift. Before any remote mutation, `latchd` writes a checked, durable audit record of deletion intent (`try_append_audit`) and seals a crash-recovery intent record so interrupted deletions reconcile cleanly after a restart. After deletion, `latchd` evicts the item from the local mirror and clears runtime state: item tracking in `ReferencePolicy` (`Run`, `Inject`, and `Credential`), active `RunProxyGrant` routes, pending approvals and TOTP state, and any `_latch_oauth_overlay` entry on permanent purge.
  - Admin approval tokens are bound to `caller_uid`, and `WaitApproval` enforces plane and UID checks before taking one-time tokens.
- **Residual risks:**
  - Deleting a vault item does not revoke the credential at its upstream provider, does not recall values already delivered to child processes or injected files, and does not rewrite earlier immutable offline backups.
  - Upstream Bitwarden and Vaultwarden APIs lack server-side `If-Match` or `revisionDate` enforcement on delete requests (`PUT /api/ciphers/{id}/delete` and `DELETE /api/ciphers/{id}`). This leaves a sub-second race window between `latchd`'s sync verification after approval and server execution, which Trash mitigates as the default mode.
  - Bitwarden Cloud purges Trash automatically after 30 days. Vaultwarden keeps Trash indefinitely unless `TRASH_AUTO_DELETE_DAYS` is set.

### Pluggable `[[approvers]]`, Spoofing, Replay, and Fatigue

- **Goal:** Forge an approval, replay a signature from another protocol domain, substitute a synced cloud passkey for a hardware-bound key, race two approvers to mint duplicate leases, or spam prompts until the user clicks approve.
- **Mitigations:**
  - `latchd` signs and verifies only under `latch-capability-v1\0`. Domain separation ensures signatures from other systems (such as sudo elevation relays) cannot verify as Latch capability approvals.
  - Verification follows a strict error order: `unsupported_alg -> unknown_key -> expired -> bad_signature`.
  - WebAuthn assertions require `type == "webauthn.get"`, exact challenge `SHA-256(context || payload)`, exact enrolled `origin`, `crossOrigin` absent or `false`, matching `rpIdHash`, and `UP` and `UV` flags set. Backup-eligible (`BE`) keys are rejected by default (`allow_synced_passkeys = false`).
  - Enrolled key directories (`keys_dirs`, defaulting to `/etc/latch/keys/<user>`) must be root-owned and non-writable by non-root users. Key files are accepted only when filename, embedded `keyId`, and `base64url_nopad(SHA-256(SPKI_DER)[0..16])` agree. Conflicting definitions for the same `keyId` across multiple `keys_dirs` fail closed.
  - `[[approvers]]` fan-out dispatches the canonical payload to all configured approvers (`local_secure_enclave`, `local_fido2`, `relay_socket`, `exec`) in parallel. Signature verification runs outside the capability-table and pending-approval locks so slow or untrusted transports cannot stall the daemon.
  - Committing an approval acquires locks in fixed order (`cap_table` then `pending_approvals`) and performs a compare-and-swap check (`PendingResolution::Pending`, unexpired, exact canonical payload match). The first valid signature commits once, notifies waiters, and cancels competing approvers by closing stdin, killing helper processes via `kill_on_drop`, and calling `LAContext.invalidate()` in `latch-se-approver`.
  - A 60-second silent cooldown per `(uid, capability)` applies after denial to prevent prompt fatigue.
  - Timer-scoped approvals allow up to 100 uses within TTL when no explicit use cap is set, reusing matching bound operations in the same session without re-prompting. Explicit single-use operations (`default_max_uses = 1`, passkey signing, `latch inject`, capture saves, and generation approvals) stay single-use.
- **Residual risk (single-UID macOS Touch ID):** On a single-user macOS machine where an agent shares the interactive user's UID, a compromised process under that UID can draw spoofed local prompts or compete for GUI focus. It still cannot extract the CryptoKit Secure Enclave private key or forge an `es256-der` signature without Touch ID biometric approval on the Secure Enclave hardware key.

### Vault Provider Isolation and Cipher Downgrade Protection

- **Goal:** Copy secrets from an external live vault onto Latch's disk, hijack an `exec` vault helper binary, downgrade encryption to unauthenticated AES-CBC, weaken KDF work factors, or tamper with stored metadata.
- **Mitigations:**
  - `VaultProvider` uses closed enum dispatch across `local`, `bitwarden`, `deadbolt`, and `exec`.
  - Providers declare `VaultStorageMode::Mirrored` (`local`, `bitwarden`) or `VaultStorageMode::Live` (`deadbolt`, `exec`). Live providers are queried on demand and never persist values into Latch's SQLite database.
  - `ExecVaultProvider` spawns the helper directly with no shell, bounds each run to 10 seconds and 64 KiB of zeroized output, and verifies the binary before every run. The binary must be an absolute path to an executable regular file owned by root or the daemon UID, not group- or world-writable, and reached only through trusted non-writable ancestor directories (including symlink targets). In `latchd`, the child environment is stripped to only the minimal passthrough list (`HOME`, `PATH`, `USER`, `LOGNAME`, `LANG`, `LC_ALL`, `TMPDIR`); additional entries via `ExecProviderConfig.env` apply only when embedding `ExecVaultProvider` directly in Rust.
  - `VaultStore` binds `aad_version` into every XAES-256-GCM record. Version `1` preserves legacy mirrored rows and `LATCHBK1` backups. Version `2` authenticates `item_id`, `vault_id`, `revision_date`, `kind`, `browser_fillable`, and opaque `provider_meta_bytes` verbatim and never reconstructs provider fields from unauthenticated v1 columns.
  - Bitwarden sync rejects unauthenticated Type 0 ciphers, runs constant-time MAC checks before Type 2 AES-CBC decryption, and verifies AEAD tags on XAES-256-GCM and Type 7 COSE Encrypt0 records. It enforces live KDF minimums (`PBKDF2 >= 600,000` iterations; `Argon2id >= 32 MiB`, `>= 3` iterations) and scopes sync strictly to `allowed_collection_ids`, `allowed_folder_ids`, and opt-in `include_personal_logins`. When `allowed_collection_ids` is empty, sync unwraps neither the RSA private key nor any organization key.

### Standard Ecosystem Helpers (`git-credential-latch`, `docker-credential-latch`, `latch-browser-host`, `latch-approve-fido2`)

- **Goal:** Abuse a Git or Docker helper to extract raw secrets without approval, inject protocol lines via newlines in host or credential fields, let an unauthorized browser extension talk to `browser.sock`, or trick the local FIDO2 approver into signing a non-canonical or expired challenge.
- **Mitigations:**
  - `git-credential-latch` and `docker-credential-latch` call `AgentRequest::CredentialHelper`, which requires `CapVerb::Reveal` gated by `[daemon].default_credential_helper_tier = "signed_approval"`. Both enforce HTTPS (allowing loopback HTTP only under explicit opt-in), reject `\r`, `\n`, and `\0` control-character injection, and zeroize credential buffers on drop. On `store` and `erase`, `git-credential-latch` exits `0` silently as a read-only no-op, while `docker-credential-latch` writes a read-only diagnostic to stderr and exits `1`.
  - `latch-browser-host` bridges Chromium and Firefox Native Messaging length-prefixed JSON (protocol v6, bounded at 64 KiB inbound and 1 MiB outbound) onto `browser.sock` under host name `dev.latch.browser`. When `LATCH_ALLOWED_EXTENSION_ORIGINS` is set, it validates the browser-supplied extension origin argument before connecting to `browser.sock`. It also rejects mismatched `frameOrigin` or `formActionOrigin` and malformed origins before forwarding requests.
  - `latch-approve-fido2` validates the canonical `CapabilityApprovalPayload` and expiration before invoking `fido2-assert` for an enrolled `webauthn-es256` key listed in `payload.key_ids`. The hardware token signs the `latch-capability-v1\0` WebAuthn challenge without exposing private key material. In non-interactive daemon mode (`local_fido2`), it invokes `fido2-assert -G -t up=true -t uv=true` without `-v` so a headless daemon never blocks on a missing TTY, and returns actionable `latch approve <request_id>` guidance if the token requires a PIN. It passes `-v` only when run interactively with `--pin` (or `--interactive`) in a terminal.

### Local Disk Inspection, Clock Manipulation, and Log Tampering

- **Goal:** Read plaintext secrets from SQLite or memory dumps, roll back the system clock to extend expired leases, or erase audit entries.
- **Mitigations:**
  - Process hardening at daemon startup sets `RLIMIT_CORE=0`, `PT_DENY_ATTACH` on macOS, `PR_SET_DUMPABLE=0` on Linux, and scrubs sensitive parent environment variables.
  - All secret containers (`SecretBytes`, `SecretString`, `RedactedExecEnv`, `RedactedInjectValues`, `RedactedCredential`, `ResolvedFillValues`) implement `ZeroizeOnDrop` and emit redacted `Debug` output.
  - Local SQLite mirrors encrypt every vault record with XAES-256-GCM and a 192-bit random nonce. Offline backups require post-quantum `age` recipients (`age1pq1...` or `age1tagpq1...`) or Argon2id-derived keys plus XAES-256-GCM.
  - Capability lease TTLs run against a monotonic clock, immune to wall-clock rollback.
  - Audit entries are SHA-256 hash-chained (`prev_hash` -> `entry_hash`) with an external head-hash anchor checked by `verify_chain()`.

## 3. Out of Scope and Residual Risks

- Compromise of the host kernel or root account running `latchd`.
- Side-channel extraction of keys from host RAM while the vault is unlocked (mitigated operationally via `wipe_on_lock()` and short lease lifetimes).
- Malicious upstream APIs that legitimately receive an injected token on an allowlisted route.
- On macOS, a secret-bearing child process under `latch run` that double-forks and calls `setsid` to reparent to PID 1, bypassing ancestry taint when running under the same OS UID as the agent.
- On a single-UID macOS host, UI focus contention or spoofed local approval prompts from another process running as the same user (cryptographic signing remains confined to the Secure Enclave key behind Touch ID).
- Plaintext secret files created by `latch inject` while they remain on disk at mode `0600` under the user's UID.
- Clients that pin TLS certificates or ignore standard environment CA variables cannot use forward HTTPS MITM (`latch run --proxy`) and must use base-URL reverse proxy mode instead.
- Deleting a remote vault item via `latch vault delete` does not revoke the credential upstream, recall values already delivered to child processes or injected files, or alter earlier immutable offline backups. It also remains subject to a sub-second upstream race because Bitwarden and Vaultwarden lack server-side `If-Match` or `revisionDate` checks on delete.
