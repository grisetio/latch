# latch-crypto

Cryptographic primitives for Latch: Bitwarden v1 and v2 ciphers, Bitwarden KDFs, the encrypted
local vault store, XAES-256-GCM, TOTP, OpenSSH keys, passkey assertions, and credential
generation.

## Modules

| Module | Role |
| --- | --- |
| `bitwarden` | Bitwarden EncString ciphers: Type 2, Types 4 and 6, and Type 7 (COSE_Encrypt0). |
| `kdf` | Bitwarden PBKDF2-HMAC-SHA256 and Argon2id, plus HKDF-SHA256 key stretching. |
| `store` | Encrypted SQLite vault mirror and LATCHBK1 offline backups. |
| `xaes` | C2SP XAES-256-GCM (192-bit nonce) over AES-256-GCM. |
| `totp` | RFC 6238 TOTP and `otpauth://` parsing. |
| `ssh_keys` | `openssh-key-v1` keys; `rsa-sha2-256`, `rsa-sha2-512`, and `ssh-mldsa44-ed25519`. |
| `webauthn` | ES256 passkey assertions. |
| `generate` | Passwords, passphrases, byte secrets, and identifiers from OS randomness. |
| `secret` | Zeroized byte and string containers with constant-time equality and redacted `Debug`. |

## Bitwarden ciphers

- Type 2 is AES-256-CBC with Encrypt-then-MAC HMAC-SHA256. Decryption verifies the HMAC in
  constant time before it decrypts anything.
- Type 0 (`AesCbc256_B64`) has no MAC and is rejected. Type 1 (`AesCbc128_HmacSha256_B64`) is
  obsolete and is rejected.
- Types 4 and 6 wrap keys with RSA-2048 OAEP, using SHA-1 and SHA-256 respectively.
- Type 7 is a v2 COSE_Encrypt0 with XAES-256-GCM (COSE algorithm `-70010`) or
  XChaCha20-Poly1305 (`-70000`). These are the official Bitwarden algorithm IDs.
- A v2 item encrypts its `data` envelope under a fresh per-item key. The item key is wrapped
  separately.

## KDF floors

- Live vaults must meet the production floors in `KdfPolicy`: a PBKDF2 iteration minimum, and an
  Argon2id minimum of 32 MiB memory and a minimum iteration count.
- Relaxed bounds exist only for tests, through `KdfPolicy::custom_for_tests`.
- The stretched master key is 64 bytes: HKDF-SHA256-Expand with `info = "enc"` and
  `info = "mac"`.

## Vault store

- The store never writes a plaintext secret to disk. Items are XAES-256-GCM encrypted under the
  vault master key with a random 24-byte nonce.
- The master key comes from the passphrase through Argon2id (at least 32 MiB and 3 iterations)
  and a persisted random 16-byte salt. Opening verifies an encrypted key-check record before it
  returns the store. A vault with items but no key-check record must decrypt its first item
  instead.
- Sealed metadata uses the AAD `latch-meta-v1`, a NUL byte, and the metadata key.

Each item row records the AAD version it was authenticated under.

- v2 AAD: `latch-vault-v2`, then `item_id`, `vault_id`, `revision_date`, `kind`, and the
  browser-fillable flag, each separated by NUL. Then the provider metadata length as a big-endian
  `u32`, then the provider metadata bytes verbatim.
- v2 text fields must not contain NUL. Otherwise two different (item, vault) pairs could
  authenticate under the same AAD bytes.
- v1 rows predate the `vault_id`, `item_kind`, and `provider_meta_bytes` columns. A v1 row is
  trusted only when those columns hold their defaults: the default vault, `login`, and empty
  provider metadata. Moving a v1 row to another vault fails authentication.
- v1 AAD covers the stored `collection_ids_json` text verbatim, including whitespace. The JSON is
  authenticated first and parsed only after decryption succeeds.
- List and export read one SQLite snapshot and authenticate each row before they expose any
  policy metadata.
- Exports are v2 LATCHBK1 snapshots that include projected v1 rows. Restore authenticates the
  whole snapshot first, then applies it atomically. It accepts v1 and v2 snapshots.

## Generation

- Every random index uses unbiased rejection sampling. A 32-bit draw below `2^32 mod bound` is
  discarded, so every residue has equal weight. The number of draws is capped.
- Entropy is counted in whole bits. Passphrases count only independent word choices.
- Output buffers are reserved at full size first, so no secret prefix is left behind by a
  reallocation.
- Generated values are zeroized on drop and redacted in `Debug`.
- The pinned EFF Large Wordlist has four hyphenated entries. Passphrases may use them.
  Identifiers reserve punctuation for separators and skip them.

## Other invariants

- XAES-256-GCM doubles in GF(2^128) in constant time.
- `openssh-key-v1` parsing checks the deterministic padding bytes `1, 2, 3, ...`.
- `ssh-mldsa44-ed25519` signs with ML-DSA-44 (FIPS 204) and Ed25519. Verification requires both
  halves to pass.
- Passkey signing is called only after the broker has checked the RP against the origin and
  authorized the credential. Key material is borrowed from the unlocked vault and is never
  serialized or logged. The struct field order fixes the signed byte string.
