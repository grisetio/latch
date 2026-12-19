# `latch-se-approver`

Standalone macOS Secure Enclave local approver helper for Latch (`latch-approval-v1`).

It stores a CryptoKit `SecureEnclave.P256.Signing.PrivateKey` as an opaque `dataRepresentation` blob inside a `0600` local key file rather than the macOS Keychain. Because it does not touch the Keychain, it requires no Apple Team ID, provisioning profile, or signing entitlements, and it works from unsigned CLI or Nix builds.

## Build

```sh
swiftc -O main.swift -o latch-se-approver
```

Requires macOS with a Secure Enclave and Touch ID enrolled.

## Subcommands

### `keygen`

Generates a Secure Enclave P-256 signing key protected by `[.privateKeyUsage, .biometryCurrentSet]`. It writes the private key file atomically at mode `0600` (refusing to overwrite an existing file), prints a Latch `KeyFile` JSON document to stdout, and prints the Crockford `XXXXX-XXXXX` comparison code to stderr.

Write the enrolled public key to a temporary file, then install it as root:

```sh
latch-se-approver keygen \
  --key-file ~/.local/share/latch/se-approver.key \
  --label "MacBook Touch ID" \
  > /tmp/se-key.json

key_id=$(sed -n 's/.*"keyId":"\([^"]*\)".*/\1/p' /tmp/se-key.json)
sudo install -d -o root -m 0755 "/etc/latch/keys/$USER"
sudo install -o root -m 0644 /tmp/se-key.json "/etc/latch/keys/$USER/${key_id}.json"
rm -f /tmp/se-key.json
```

### `info`

Prints `keyId`, `publicKey` (base64url X.509 SPKI DER), and `comparisonCode` as JSON without triggering Touch ID.

```sh
latch-se-approver info --key-file ~/.local/share/latch/se-approver.key
```

### `approve`

Speaks Latch's stdio NDJSON `exec` approver protocol:

```sh
latch-se-approver approve --key-file ~/.local/share/latch/se-approver.key
```

1. Reads one compact JSON line from stdin: `{"type":"request","payload":"<b64url>"}`.
2. Decodes and validates the canonical `CapabilityApprovalPayload` (`v == 1`, `kind == "capability"`, `expiresAt > now`, `keyIds` contains this key's `keyId`, and no unknown fields).
3. Prompts Touch ID via `LAContext`. The sanitized prompt reason displays the capability ID, verb, methods, target, host, user, TTL, and max uses.
4. Signs `b"latch-capability-v1\0" || payload_bytes` with the Secure Enclave key and writes one compact JSON line to stdout:
   - Approved: `{"type":"response","decision":"approve","keyId":"<id>","alg":"es256-der","signature":"<b64url DER>"}`
   - Denied or cancelled by the user: `{"type":"response","decision":"deny"}`
   - Unavailable or rejected before prompting (validation error, expiry, key mismatch, unavailable Touch ID, or changed biometry domain state): `{"type":"cancel","reason":"..."}`
5. Monitors stdin EOF, explicit `{"type":"cancel"}` lines, `SIGTERM`, `SIGINT`, and payload expiry on a background `DispatchSource`. When `latchd` cancels the approver because another approver won, `LAContext.invalidate()` dismisses the Touch ID sheet immediately and the process exits cleanly without writing a response.

## Implementation Invariants

- **Byte-for-byte canonical JSON:** `encodeCanonicalPayload` serializes `CapabilityApprovalPayload` in exact field declaration order with `serde_json`-compatible escaping so re-encoded output matches `latch_protocol::CapabilityApprovalPayload::to_canonical_bytes()` byte for byte.
- **Strict base64url decoding:** `base64UrlDecode` rejects padding and non-canonical trailing bits by re-encoding and checking exact equality, matching Rust `URL_SAFE_NO_PAD`.
- **Display sanitization:** Before rendering the Touch ID sheet, `sanitizeDisplayText` escapes control characters, line and paragraph separators, DEL (`0x7F`), BiDi overrides, and invisible format scalars, and normalizes non-ASCII whitespace to ASCII space.
- **Single lifecycle owner:** `ApprovalCoordinator` owns the entire approval lifecycle from stdin monitoring through response flush and external cancellation state.
- **Forced exit fallback:** If `LAContext.invalidate()` does not unwind the worker thread after cancellation or timeout, the coordinator restores stdin flags and forces exit after `500 ms`.
- **Biometrics only:** `LAContext.localizedFallbackTitle` is set to `""` so a failed biometric match never offers a password button that cannot unlock the Secure Enclave key.
- **Exclusive key file writes:** `keygen` checks `lstat` before key creation, writes to a sibling temporary file with `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW` at mode `0600`, calls `fsync`, and installs the target with `renamex_np(..., RENAME_EXCL)` to prevent overwrites and symlink races.
