# Latch Threat Model

This document defines the security boundaries, trust assumptions, and mitigations enforced by `latch`.

## 1. Security Goals

1. **Zero secret material in agent context**: Agents receive capability leases and value-free metadata, never raw API keys, passwords, passkey private keys, or TOTP seeds (unless an explicit, audited `reveal` capability is granted).
2. **Hardware-signed escalation**: Minting or widening a capability lease that requires approval MUST be authorized by an enrolled P-256 hardware key (`es256-der`) or a device-bound WebAuthn passkey (`webauthn-es256`) signing `latch-capability-v1\0 || canonical_payload`.
3. **Strict transport & target confinement**: Secret injection is bound to exact `(scheme, host, port)`, canonicalized HTTP paths, and explicit header/body slots.
4. **Offline resilience without plaintext at rest**: Local vault mirrors and NAS backups are authenticated-encrypted at rest with XAES-256-GCM.
5. **Tamper-evident accountability**: Every policy evaluation and capability decision is appended to a SHA-256 hash-chained JSONL audit log anchored externally, without ever logging secret values or HTTP request bodies.

## 2. Threat Actors & Attack Surfaces

### Compromised or Prompt-Injected Agent
- **Goal**: Exfiltrate raw secrets, pivot a narrow capability to mint persistent credentials, or abuse a browser session to submit credentials to an attacker-controlled origin.
- **Mitigations**:
  - Separate Unix sockets (`agent.sock` vs `betake.sock` vs `admin.sock`) with OS peer credential enforcement.
  - Non-implying `CapVerb` permissions (`http_proxy` never implies `reveal` or `exec_inject`).
  - Strict canonical HTTP matcher rejecting path traversal (`..`, `%2e`, `%2f`, `\`, `%5c`), matrix parameters (`;`), double percent-encoding (`%25`), fragments (`#`), and method-override header smuggling (`X-HTTP-Method-Override`, `X-Method-Override`, `X-Http-Method`).
  - Built-in credential-minting denylist blocking endpoints such as `POST /user/keys`, `POST /user/gpg_keys`, and `iam:CreateAccessKey` unless explicitly overridden in policy.
  - Exact `(scheme, host, port)` origin binding on `betake.sock` (`origin`, `frame_origin`, and `form_action_origin` must all match and use HTTPS, with loopback HTTP allowed only under explicit test configuration).
  - Instant `revoke_thread` and cascading child-attenuation revocation.

### Approval Spoofing, Replay, and Fatigue
- **Goal**: Forge an approval, replay an old `t3-elevation` sudo signature as a capability approval, use a synced cloud passkey when hardware-bound keys are required, or spam prompts until the user clicks approve.
- **Mitigations**:
  - Distinct signature domain separation: `t3-elevation-v1\0` for sudo elevation versus `latch-capability-v1\0` for capability leases.
  - Strict verification order: `unsupported_alg -> unknown_key -> expired -> bad_signature`.
  - WebAuthn assertions require `type == "webauthn.get"`, exact challenge `SHA-256(context || payload)`, exact enrolled `origin`, `crossOrigin` absent or `false`, matching `rpIdHash`, `UP` and `UV` flags set, and `BE` (backup eligible) rejected by default (`allow_synced_passkeys = false`).
  - Key files are accepted only when filename, embedded `keyId`, and `base64url_nopad(SHA-256(SPKI_DER)[0..16])` agree.
  - Anti-fatigue 60-second silent cooldown per `(session, capability)` after denial.

### Vault Server Compromise or Malicious Cipher Downgrade
- **Goal**: Downgrade encryption to unauthenticated AES-CBC (Bitwarden Type 0), weaken KDF work factors, tamper with ciphertexts, or expose unrelated collections to agents.
- **Mitigations**:
  - Unauthenticated cipher types (Type 0) are unconditionally rejected.
  - Constant-time MAC verification (`subtle::ConstantTimeEq`) always runs before AES-CBC decryption for Type 2; AEAD tag verification gates all XAES-256-GCM / Type 7 COSE Encrypt0 decryptions.
  - Live KDF minimums are pinned (`PBKDF2 >= 600,000` iterations; `Argon2id >= 32 MiB`, `>= 3` iterations).
  - Sync strictly scopes agent-visible vault items to explicitly configured Bitwarden collection IDs (`allowed_collection_ids`) and personal folder IDs (`allowed_folder_ids`, every item type in the folder). The opt-in `[bitwarden].include_personal_logins = true` also admits personal (no organization) Login items; other personal Secure Notes, Cards, Identities, and SSH Keys stay out of scope unless they sit in an allowed folder.
  - Organization keys reach the client wrapped in RSA-2048-OAEP, which is not quantum-resistant. Personal folder items are encrypted only with the symmetric AES-256 user key. When `allowed_collection_ids` is empty, sync decrypts neither the RSA private key nor any organization key or collection name.
  - `latch vault migrate-to-folder` runs inside latchd with the sealed API key and user key, so no master password or secret value crosses `admin.sock`. Its response and audit entry carry only item IDs, item names, and counts.

### Local Disk Inspection, Clock Manipulation, and Log Tampering
- **Goal**: Read plaintext secrets from SQLite or memory dumps, roll back the system clock to extend expired leases, or erase audit entries.
- **Mitigations**:
  - All secret containers (`SecretBytes`, `SecretString`) implement `ZeroizeOnDrop` and emit redacted `Debug` output.
  - Local SQLite mirror encrypts every vault record with XAES-256-GCM using a 192-bit random nonce; offline backups use Argon2id-derived keys + XAES-256-GCM.
  - Capability lease TTLs are tracked against a monotonic clock, immune to wall-clock rollback.
  - Audit entries are SHA-256 hash-chained (`prev_hash` -> `entry_hash`) with an external head-hash anchor checked by `verify_chain()`.

## 3. Out of Scope / Residual Risks

- Compromise of the host kernel or root account running `latchd`.
- Side-channel extraction of keys from host RAM while the vault is unlocked (mitigated operationally via `wipe_on_lock()` and short lease lifetimes).
- Malicious upstream APIs that legitimately receive an injected token on an allowlisted route.
