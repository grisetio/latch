# `latch-se-approver`

Standalone macOS Secure Enclave local approver helper for Latch (`latch-approval-v1`).

It stores a CryptoKit `SecureEnclave.P256.Signing.PrivateKey` as an opaque `dataRepresentation` blob inside a `0600` key file rather than the macOS Keychain, so it requires no Apple Team ID, provisioning profile, or signing entitlements and works from unsigned CLI or Nix builds.

## Enroll Touch ID

Run this **as your login user**, with Touch ID set up and available. Do not prefix it with `sudo`.

```sh
latch-se-approver enroll
```

This creates a Secure Enclave P-256 key and installs only its public key. If `latch init` already created your key, use the command it printed instead. For example, for the default profile:

```sh
latch-se-approver enroll \
  --key-file "${XDG_DATA_HOME:-$HOME/.local/share}/latch/se-approver.key" \
  --label latch-personal-touch-id --reuse-existing
```

| Option | Behavior |
| --- | --- |
| `--key-file PATH` | Defaults to `${XDG_DATA_HOME:-$HOME/.local/share}/latch/se-approver.key`. If neither variable is set, the home fallback is `/tmp/latch-home-<uid>`. New keys require a private `0700` parent directory. |
| `--label LABEL` | Defaults to `<short-hostname> Touch ID`. Use 1 to 128 printable characters. |
| `--reuse-existing` | Requires a local JSON key owned by you and inaccessible to group and others. Never generates or overwrites a key. |
| `--json` | On success, prints `keyFile`, `keyId`, `comparisonCode`, `label`, `enrolledAt`, and `target` as one JSON object on stdout. Diagnostics go to stderr. |

The helper restores the local key, checks its public key and any recorded Touch ID state, and shows the comparison code before requesting administrator approval. Only the public JSON goes to the installer through `sudo`. The helper then verifies the root-owned `0644` file at `/etc/latch/keys/<user>/<keyId>.json`. A retry with the same public key preserves the original label and enrollment time. A different key, unsafe permissions, or a symlink fails closed.

**If installation is refused:** Keep the local `.key` file private. The resolved helper must be root-owned and not group- or world-writable, and every directory up to `/` must be root-owned and not world-writable (group-writable directories are accepted only when protected by the sticky bit, such as `/nix/store`). A development build or a user-owned package prefix fails this check. Ask an administrator to install a verified copy in a protected location such as `/nix/store` or `/usr/local/bin`. Use that copy to run the printed `--reuse-existing` command. If you simply declined `sudo`, retry the printed command when ready. For a custom public key directory, follow the manual installation instructions from `latch init` instead.

## Build and test

```sh
swiftc -O main.swift -o latch-se-approver
```

The enrollment tests run on macOS without root or Secure Enclave hardware. From this directory:

```sh
swiftc -O -D LATCH_SE_TEST main.swift EnrollmentTests.swift -o enrollment-tests
./enrollment-tests --verbose
```

## Lower-level commands

### `keygen`

Generates a Secure Enclave P-256 signing key protected by `[.privateKeyUsage, .biometryCurrentSet]`, atomically writes the key file with mode `0600` (refusing to overwrite an existing file), prints a Latch `KeyFile` JSON document to stdout, and writes the Crockford `XXXXX-XXXXX` comparison code to stderr.

```sh
latch-se-approver keygen \
  --key-file ~/.local/share/latch/se-approver.key \
  --label "MacBook Touch ID"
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
