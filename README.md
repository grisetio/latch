# latch

`latch` is a standalone, open-source agentic secret broker written in Rust. It keeps credentials out of agent contexts, mediates access through attenuated, hardware-approved capability leases, and syncs natively with Bitwarden and Vaultwarden (v1 and v2 encryption).

## Architecture

The workspace is split into focused crates with `#![forbid(unsafe_code)]` everywhere except minimal audited OS FFI in `crates/latch-platform`, and zero-secret logging guarantees:

- **`crates/latch-protocol`**: Shared NDJSON wire protocol for `agent.sock`, `betake.sock`, and `admin.sock`, capability identifiers and value-free catalog types, actionable `latch:` error formatting, and the `t3-elevation` v1 / `latch-capability-v1` hardware signature verifier (`es256-der` and `webauthn-es256`).
- **`crates/latch-crypto`**: Zeroized `SecretBytes`/`SecretString` containers, native Bitwarden v1 (PBKDF2/Argon2id, HKDF-SHA256, Type 2 AES-256-CBC + HMAC-SHA256, Types 4/6 RSA-OAEP) and v2 (C2SP XAES-256-GCM, Type 7 COSE Encrypt0, per-item keys) cryptography, RFC 6238 TOTP, OpenSSH RSA and post-quantum hybrid `ssh-mldsa44-ed25519` key handling, and an encrypted local SQLite vault mirror with offline encrypted backup export.
- **`crates/latch-bitwarden`**: Native async Bitwarden/Vaultwarden HTTP sync client (`reqwest` + `rustls`) supporting prelogin, API key and password grants, vault sync scoped to organization collections (`[bitwarden].allowed_collection_ids`), personal folders (`[bitwarden].allowed_folder_ids`, decrypted with the symmetric user key alone and with no RSA key unwrapping when no collection is allowed), and opt-in personal Login items (`[bitwarden].include_personal_logins`) into the encrypted local store, conflict-checked cipher creation and updates, and `latch vault migrate-to-folder <name>`, which copies every allowed collection item into a personal folder inside latchd and returns only a value-free `old_id -> new_id` mapping. The migration is idempotent by item name, never modifies or deletes the organization items, and supports Login and Secure Note items.
- **`crates/latch-policy`**: Capability lease table with parent-child attenuation, opaque 256-bit constant-time tokens, monotonic TTLs, thread-scoped and cascading revocation, anti-fatigue denial cooldowns and promotion suggestions, pending capability rules, strict canonical HTTP and origin matchers with credential-minting denylists, and a tamper-evident hash-chained JSONL audit ledger.
- **`crates/latch-platform`**: Daemon startup hardening (`RLIMIT_CORE=0`, `PT_DENY_ATTACH` on macOS, `PR_SET_DUMPABLE=0` on Linux, parent env scrubbing), Unix peer credential extraction (`LOCAL_PEERCRED`/`LOCAL_PEERPID`/`LOCAL_PEERTOKEN` on macOS, `SO_PEERCRED` on Linux), root-owned key directory verification, and `KeyUnsealer` implementations (`AgeSeUnsealer`, `PassphraseUnsealer`, `MemoryUnsealer`).
- **`crates/latch-proxy`**: Dual reverse HTTP proxy and forward HTTPS MITM proxy (`hyper` 1 + `rustls` + `rcgen` ephemeral per-session CA) with dial-time SSRF protection (a capability may set `allow_private_ip` to reach a tailnet or LAN upstream from its own routes; cloud metadata, loopback, link-local, and reserved ranges stay blocked), outbound real-value leak blocking over request bodies bounded at 16 MiB (a capability may set `max_request_body_bytes`, from 1 byte to 512 MiB, for routes that upload large assets), `Accept-Encoding: identity` enforcement, `206`/redirect/encoding guards, chunk-safe streaming response redaction, OAuth capture/reseal, a reverse-proxy-only lease fallback that accepts the lease token in an `InjectHeader` slot (`Authorization: Bearer <lease>` or `x-api-key: <lease>`) and overwrites it with the real secret, and protocol-native signers (OCI RSA-SHA256, AWS SigV4, GitHub App 1h token minter, Tailscale OAuth exchanger).
- **`crates/latch-ssh`**: OpenSSH `ssh-agent` protocol server (`SSH_AUTH_SOCK`) with `session-bind@openssh.com` destination host-key allowlists, `allow_sshsig` separation between login and git commit signing, RSA-SHA2 and hybrid `ssh-mldsa44-ed25519` signing, and audit ledger integration.
- **`crates/latch-daemon` (`latchd`)**: Broker daemon serving isolated `agent.sock`, `betake.sock`, and `admin.sock` Unix sockets, reverse and forward proxies, SSH agent, declarative `latch.toml` with live hot-reload, and `t3-elevation` hardware-signed approval relay verification.
- **`crates/latch-cli` (`latch`)**: Synchronous CLI (`catalog`, `status`, `request`, `wait`, `run` with ephemeral env injection and 100ms tail-hold masked output, `reauth`, `doctor`, `audit verify`, `vault`, `lease`) and value-free stdio MCP server (`latch mcp`).

See [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) for trust boundaries and security invariants.

## Build & Verify

```bash
nix build --no-link
nix develop -c cargo fmt --all -- --check
nix develop -c cargo clippy --workspace --all-targets -- -D warnings
nix develop -c cargo test --workspace
```

## License

MIT — see [`LICENSE`](LICENSE).
