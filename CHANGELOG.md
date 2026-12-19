# Changelog

All notable changes to Latch are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) (`0.1.x` pre-1.0 alpha).

## [Unreleased]

### Added

- **Remote vault item deletion (`latch vault delete <ITEM_ID>`):**
  - Added `admin.sock`-only deletion for Bitwarden and Vaultwarden vaults with `--vault <VAULT_ID>`, `--permanent`, `--retire-denied`, `--dry-run`, `--wait`, `--request-id`, `--approval-token`, and `--json`.
  - Soft deletion moves an in-scope personal Login or Secure Note inside `allowed_folder_ids` to Trash under hardware-signed `latch.admin.vault_trash` (`methods: ["trash"]`). Passing `--permanent` requires `latch.admin.vault_purge` (`methods: ["permanent_delete"]`).
  - Added daemon-owned preflight and target synthesis, strict sync checks after approval, reconciliation of sealed crash-recovery intents, eviction from the local mirror, and `_latch_oauth_overlay` eviction on permanent purge.

### Changed

- **Minimum item count for backup restores (`latch-backup`):** Excluded tombstones for static capabilities with `approval_tier = "deny"` from the default `min_items` count while honoring explicit `[backup].min_items` overrides verbatim.

### Security

- Bound admin approval tokens to `caller_uid` and enforced plane and UID checks in `WaitApproval` before consuming one-time tokens.
- Added item tracking to `ReferencePolicy::Inject` and `ReferencePolicy::Credential` so runtime invalidation covers injected templates and leases for credential helpers when a vault item changes or is deleted.
- Acquired the `vault_writes` lock during local `secret delete` to serialize mutations to the local store with vault writes.
- Required checked, durable appends to the audit ledger (`try_append_audit`) before remote vault deletion so mutations fail closed if the ledger cannot record intent.

## [0.1.0]

Initial open-source release of Latch implementing the Latch Standard (v1).

### Added

- **Core broker daemon (`latchd`) and CLI (`latch`):**
  - Five decoupled planes: Core Broker, Agent Plane (`agent.sock`), Browser Plane (`browser.sock`), Approval Plane (`latch-approval-v1`), and Vault Provider Plane (`VaultProvider`).
  - Protocol-neutral capability verbs (`discover`, `http`, `exec`, `ssh`, `browser_fill`, `browser_passkey`, `browser_capture`, `browser_session`, `generate`, `reveal`) and extensible HTTP `auth_scheme` registry (`bearer`, `header`, `basic`, `placeholder_swap`, `aws.sigv4`, `oci.rsa_sha256`, `github.app`, `oauth2.client_credentials`, `oauth2.authorization_code`, `tailscale.oauth`, `mtls`, and custom schemes).
  - Unified resource addressing for named capabilities (`cap:<id>`) and vault references (`latch://` and `deadbolt://`).
  - Monotonic timer-scoped leases, parent-child attenuation, cascading revocation, session revocation (`session_revoke`), denial cooldowns, and a JSONL audit log chained with SHA-256 hashes.
  - Declarative `config_version = 2` TOML configuration with hot reload and optional listeners.
- **Caller isolation and runtime delivery:**
  - Kernel peer-credential allowlists on Unix domain sockets (`LOCAL_PEERCRED` on macOS, `SO_PEERCRED` on Linux).
  - Process-tree taint keyed by `(pid, start_time_us)` with Linux `PR_SET_CHILD_SUBREAPER` support.
  - Per-run reverse HTTP proxy (`/_run/<token>/<prefix>`) with format-preserving placeholders, plus a forward HTTPS MITM proxy (`latch run --proxy`) with dial-time SSRF protection, outbound leak scanning, and streaming response redaction.
  - Ad-hoc per-run routes (`--broker --route`), ephemeral environment and stdin injection (`latch run --env`, `--env-file`, `--item`), and atomic `0600` template injection (`latch inject`).
  - Blind browser capture, push-mode `latch browser fill`, daemon-side WebAuthn `passkey.sign`, and blind generation of credentials and email aliases (`latch generate`).
- **Vault providers and backups:**
  - Mirrored providers (`local` XAES-256-GCM SQLite store and native `bitwarden` v1/v2 sync) and live on-demand providers (`deadbolt` and `exec` `vault-exec-v1`).
  - Optional multi-target backup engine using post-quantum `age` (`latch-backup`, gated behind the default `backup` feature on `latch-cli`).
- **Hardware approvals and ecosystem helpers:**
  - Parallel `[[approvers]]` fan-out supporting `local_fido2`, `local_secure_enclave`, `relay_socket`, and `exec` transports verified locally under `latch-capability-v1\0`.
  - Standalone helpers in `latch-helpers`: `git-credential-latch`, `docker-credential-latch`, `latch-browser-host` (Native Messaging v6 under `dev.latch.browser`), and `latch-approve-fido2`.
  - OpenSSH `ssh-agent` server (`latch-ssh`) supporting RSA-SHA2 and hybrid `ssh-mldsa44-ed25519` keys with `session-bind@openssh.com` verification.
  - Standalone macOS Secure Enclave Touch ID helper (`native/latch-se-approver`).
- **Standard specification, schemas, and packaging:**
  - Latch Standard v1 specification (`docs/STANDARD.md`), threat model (`docs/THREAT-MODEL.md`), wire schemas, test vectors, and conformance verification (`latch-conformance`).
  - Nix flake (`flake.nix`), validated example configurations (`examples/`), and GitHub Actions CI and release workflows.
