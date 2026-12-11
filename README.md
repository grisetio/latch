# latch

`latch` is a standalone, open-source agentic secret broker written in Rust. It keeps credentials out of agent contexts, mediates access through attenuated, hardware-approved capability leases, and syncs natively with Bitwarden and Vaultwarden (v1 and v2 encryption).

## Architecture

The workspace is split into focused crates with `#![forbid(unsafe_code)]` and zero-secret logging guarantees:

- **`crates/latch-protocol`**: Shared NDJSON wire protocol for `agent.sock`, `betake.sock`, and `admin.sock`, capability identifiers and value-free catalog types, actionable `latch:` error formatting, and the `t3-elevation` v1 / `latch-capability-v1` hardware signature verifier (`es256-der` and `webauthn-es256`).
- **`crates/latch-crypto`**: Zeroized `SecretBytes`/`SecretString` containers, native Bitwarden v1 (PBKDF2/Argon2id, HKDF-SHA256, Type 2 AES-256-CBC + HMAC-SHA256, Types 4/6 RSA-OAEP) and v2 (C2SP XAES-256-GCM, Type 7 COSE Encrypt0, per-item keys) cryptography, RFC 6238 TOTP, OpenSSH RSA and post-quantum hybrid `ssh-mldsa44-ed25519` key handling, and an encrypted local SQLite vault mirror with offline encrypted backup export.
- **`crates/latch-bitwarden`**: Native async Bitwarden/Vaultwarden HTTP sync client (`reqwest` + `rustls`) supporting prelogin, API key and password grants, collection-scoped vault sync into the encrypted local store, and conflict-checked cipher creation and updates.
- **`crates/latch-policy`**: Capability lease table with parent-child attenuation, opaque 256-bit constant-time tokens, monotonic TTLs, thread-scoped and cascading revocation, anti-fatigue denial cooldowns and promotion suggestions, pending capability rules, strict canonical HTTP and origin matchers with credential-minting denylists, and a tamper-evident hash-chained JSONL audit ledger.

See [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) for trust boundaries and security invariants.

## Development

Enter the Nix development shell or run checks directly:

```bash
nix develop -c cargo clippy --workspace --all-targets -- -D warnings
nix develop -c cargo test --workspace
```

## License

MIT — see [`LICENSE`](LICENSE).
