# `latch-se-approver`

Standalone macOS Secure Enclave local approver helper for Latch (`latch-approval-v1`).

It stores a CryptoKit `SecureEnclave.P256.Signing.PrivateKey` as an opaque `dataRepresentation` blob inside a `0600` key file rather than the macOS Keychain, so it requires no Apple Team ID, provisioning profile, or signing entitlements and works from unsigned CLI or Nix builds.

## Build

```sh
swiftc -O main.swift -o latch-se-approver
```

Requires macOS with a Secure Enclave and Touch ID enrolled.

## Subcommands

### `keygen`

Generates a Secure Enclave P-256 signing key protected by `[.privateKeyUsage, .biometryCurrentSet]`, atomically writes the key file with mode `0600` (refusing to overwrite an existing file), prints a Latch `KeyFile` JSON document to stdout, and writes the Crockford `XXXXX-XXXXX` comparison code to stderr.

```sh
latch-se-approver keygen \
  --key-file ~/.local/share/latch/se-approver.key \
  --label "MacBook Touch ID" \
  > /tmp/<keyId>.json

sudo install -d -o root -m 0755 "/etc/latch/keys/$USER"
sudo install -o root -m 0644 /tmp/<keyId>.json "/etc/latch/keys/$USER/<keyId>.json"
```

### `info`

Prints `keyId`, `publicKey` (base64url X.509 SPKI DER), and `comparisonCode` as JSON without triggering Touch ID.

```sh
latch-se-approver info --key-file ~/.local/share/latch/se-approver.key
```

### `approve`

Speaks Latch's stdio NDJSON `exec` approver protocol:

1. Reads one compact JSON line from stdin: `{"type":"request","payload":"<b64url>"}`.
2. Decodes and validates the canonical `CapabilityApprovalPayload` (`v == 1`, `kind == "capability"`, `expiresAt > now`, `keyIds` contains this key's `keyId`, no unknown fields).
3. Prompts Touch ID via `LAContext` with a sanitized reason showing capability id, verb, methods, target, host, user, TTL, and max uses.
4. Signs `b"latch-capability-v1\0" || payload_bytes` with the Secure Enclave key and writes one compact JSON line to stdout:
   - Approved: `{"type":"response","decision":"approve","keyId":"<id>","alg":"es256-der","signature":"<b64url DER>"}`
   - Denied / cancelled by user: `{"type":"response","decision":"deny"}`
5. Monitors stdin EOF, explicit `{"type":"cancel"}` lines, `SIGTERM`, `SIGINT`, and payload expiry on a background `DispatchSource`. When `latchd` cancels the approver because another approver won, `LAContext.invalidate()` dismisses the Touch ID sheet immediately and the process exits cleanly without writing a response.
