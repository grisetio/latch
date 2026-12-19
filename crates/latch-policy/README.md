# latch-policy

Capability leases, strict HTTP and origin matchers, and the hash-chained audit ledger.

## Capability table

- Lease tokens are opaque 256-bit random values. They are redacted in `Debug`, zeroized on drop,
  and looked up in constant time.
- Expiry uses a monotonic clock, so wall-clock changes cannot extend a lease.
- Verbs do not imply each other. Authorization checks the rule state, the exact capability, the
  exact verb, the approved HTTP method, the approved target scope, revocation, and expiry, then
  spends one use.
- A child lease can only narrow its parent: TTL, uses, and scope never widen. Revoking a parent
  revokes its children.
- A lease carries at most one binding (browser fill, HTTP route, passkey, reveal, capture,
  generate, or vault exec). The binding is one enum, so every unbound authorize path rejects
  every bound lease, including binding kinds added later.
- A passkey lease is always single-use and bound to one challenge hash, and it cannot be
  attenuated.
- An HTTP route binding holds a digest of the full route, so any route change needs a new lease.
- After a denial, prompts for that capability are silent for 60 seconds. The cooldown is keyed by
  the OS-verified caller UID, so an agent cannot bypass it by rotating its session ID.
- Dynamic rules never shadow or overwrite a static rule and never appear in `catalog()`. A reload
  keeps dynamic rules that do not collide with a new static rule. Vault lock wipes leases and
  dynamic rules and keeps static rules.

## HTTP matcher

The canonical matcher rejects request smuggling, path traversal, method override, and requests
on the credential-minting denylist before any lease is spent.

## Origin matcher

Exact origin matching rejects a different subdomain, a different port, and plain `http` in
production. Blind fill may match a saved credential to a page through the Public Suffix List,
but the frame origin and the form action must still match the page exactly.

## Audit ledger

- An append-only JSONL file. Each entry hash is SHA-256 over `latch-audit-v1`, NUL, the previous
  hash, NUL, and the event JSON.
- An external head anchor detects truncation, deletion, insertion, and tampering. Opening a
  ledger verifies the whole chain and the anchor first.
- Events are value-free. They never carry secret values or HTTP bodies.
- The event serialization is frozen as audit format v1. Verification re-serializes each parsed
  event, so renaming, reordering, or retyping a field, or adding an always-emitted field, breaks
  every existing ledger. New optional data must be skipped when absent. Golden vectors computed
  outside Rust pin the bytes.
- A recorded decision code is never `Unknown`, because that fallback would re-serialize
  differently and break the entry hash.
