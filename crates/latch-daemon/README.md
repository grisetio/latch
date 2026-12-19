# latch-daemon

`latchd`, the Latch broker. It owns the vault, the capability table, the audit ledger, the
approval plane, and the HTTP and SSH data planes. It serves `agent.sock`, `admin.sock`,
`browser.sock`, and the SSH agent socket.

## Modules

| Path | Role |
| --- | --- |
| `main.rs` | Process entry: config load, hardening, runtime start. |
| `daemon.rs`, `sockets.rs` | Listeners and per-socket request dispatch. |
| `config.rs`, `config/starter.rs` | The `latch.toml` model, its validation, and starter configs. |
| `state.rs`, `state/` | Broker state: vault, leases, approvals, runs, OAuth, passkeys, deletion. |
| `elevation.rs` | Enrolled key loading and approval payloads. |
| `browser.rs` | `browser.sock` handling. |
| `alias_providers.rs` | Email alias providers. |

## Startup

- `latchd` hardens the process before it builds the multi-threaded Tokio runtime. The
  environment scrub is safe only while the process has one thread.
- Configuration errors exit with code 2. Hardening and runtime failures exit with code 1.

## Unlock and lock

- Unlock derives the master key and verifies the encrypted key-check record before it replaces
  the in-memory vault store. A wrong passphrase never mutates daemon state.
- Lock drops the vault store and wipes leases, token digests, the secret registry, captured
  OAuth tokens, brokered cookies, loaded SSH keys, and proxy routes. Capture operations take the
  capture lock before they check vault state, so no delivery or insertion can race the wipe.
- A lock revokes outstanding reservations, even when an unlock follows it.

## Single-use approvals

- Tier 3 actions consume a single-use hardware-signed approval token. Every precondition that
  can fail on its own is checked before the token is consumed. For example, handover export
  checks the unlock state first, so a locked vault never burns a valid approval.
- Pending approvals are verified independently, and only the final commit is serialized.
- `maxUses` in a capability approval payload is always a positive number.

## Approval targets

- Approval target strings must be unambiguous. When a component can contain the separator, it
  is escaped. The capture save target is `save:<name>:<field>`. The field escapes `%` as `%25`
  and `:` as `%3A`, so `("a:b", "c")` and `("a", "b:c")` never share an approval.
- Vault-scoped item IDs are length-prefixed: `@<len>:<vault>:<id>`. Default-vault IDs stay
  unchanged unless they start with `@`. The pair stays unambiguous even when a component contains
  separators.

## Enrolled key loading

- Each key directory must pass `verify_root_owned_dir`. Every stat error counts as insecure. A
  missing directory is skipped only when several directories are configured.
- A key file must be a regular file of at most 64 KiB named `<keyId>.json`, and it must parse.
  Otherwise loading fails. Invalid files are never skipped silently.
- Two files with the same key ID must agree on the verifying key, WebAuthn binding, and synced
  flag. A conflict is an error. A permissive loader would silently drop a key whose SPKI no
  longer hashes to the ID in its filename.

## Bitwarden item deletion

- Deletion is a signed transition from one live Bitwarden snapshot. The approval binds the
  unabridged metadata and the encrypted cipher, including the exact `deletedDate`.
- Deletion is deliberately narrower than sync. It never deletes an organization item, a login
  without a folder, or a login admitted only by `include_personal_logins`.
- Absence is never inferred from an HTTP status. A proxy 404 can hide an active item, and a lost
  reply can hide a successful mutation.
- Only the local half of an interrupted transition can be retried without a new signature. A
  crash leaves a receipt for the next strict sync. The intent is kept until the overlay write and
  the grant revocation both succeed.
- A stale preflight must not evict an item that a concurrent sync restored.
- If a client disconnects, the RPC future is dropped but the writer task keeps running. It still
  owns confirmation, eviction, and the final durable audit event.

## Concurrency

- Lock order: take the capability table before the pending-approval table. Revocation, policy
  reload, and approval verification all follow this order.
- `vault_writes` serializes every write to the deletion metadata table, including recovery during
  sync.
- Never apply a Bitwarden snapshot fetched before a concurrent create or delete.
- Re-read after every `await`: policy, enrolled RPs, the item, and the challenge can change during
  approval waits and network I/O. Vault exec, passkey signing, and deletion re-enter with a fresh
  policy and vault snapshot after each wait. They hold both locks until delivery, so a concurrent
  lock, sync, or reload cannot change the item.
- Before authorization, only metadata crosses an `await`. Stored items are read again after it.
- Runs recheck the whole plan before spending the first use under the lock, and finish every
  prompt and provider round trip before sampling the clock.
