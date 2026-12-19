# latch-bitwarden

An async Bitwarden and Vaultwarden HTTP client that syncs v1 and v2 vaults into Latch's encrypted
`VaultStore`.

## Sync scope

Only in-scope ciphers are decrypted and stored:

- organization ciphers in at least one allowlisted collection;
- personal ciphers of any type in an allowlisted folder, decrypted with the user key alone;
- personal Login items (`cipher_type == 1`) when `include_personal_logins` is set.

## Invariants

- Every item is decrypted before the first write. A partial or tampered sync never prunes valid
  local items.
- The strict sync fetch refuses a response whose `ciphers` field is missing, `null`, or not an
  array. Deletion preflight and reconciliation use it, so a truncated response is never mistaken
  for an empty vault.
- Every sync writes through the mirror module, so a mirrored row has one encoding: a neutral v2
  record whose payload is the decrypted `VaultItem` JSON and whose provider metadata is the
  cipher's canonical Bitwarden metadata.
- Cipher updates send `revisionDate` for conflict detection. HTTP 409 maps to
  `RevisionConflict`.
- Personal ciphers created by Latch are v1 Type 2 under the user key, so reading them back never
  needs an RSA-wrapped organization key. A v2 user key is rejected before any request.
- Migrating collections into a personal folder never modifies organization items, skips names
  that already exist in the folder, and validates every source before the first write.
- Cipher type numbers are Bitwarden's own, so their mapping to the neutral item kind lives here,
  not in `latch-protocol`.
