# latch-backup

The encrypted vault backup engine behind `latch backup`. Targets are `ssh`, `rclone`, and `local`.

The caller owns socket I/O and the hardware approval ceremony through `AdminTransport`. This crate
decides only what to request. Every operation returns a value-free report for the caller to print.

## Backup run

`backup run` follows these five steps in order:

1. Generate a 32-byte recovery key in memory. It is zeroized on drop.
2. Create a `0700` temporary directory and export the encrypted backup through `admin.sock`.
3. Restore-verify the `.backup` file in process against a fresh in-memory `VaultStore`. The
   restore must reach the minimum item count. An explicit `[backup].min_items` is used as given.
   Otherwise the count is the number of vault-backed capabilities, excluding
   `approval_tier = "deny"` tombstones.
4. Wrap the recovery key with a post-quantum-only `age -e -r <recipient>` and verify the output
   header.
5. Upload the `.backup` file and the `.key.age` file to every selected target and verify their
   integrity.

A target that does not receive a verified copy is listed in `failures`.

## Integrity hashes

Uploads are checked against SHA-256. When an `rclone` remote cannot report SHA-256 (for example
Google Drive), the check falls back to MD5. MD5 is used only for this upload integrity check and
never for security. The confidentiality and authenticity of a backup come from the vault
encryption and the `age` wrap.

## Restore

- A stamp is `YYYYMMDDTHHMMSSZ` or `latest`.
- The recovery key is unwrapped in memory. With `--sealed-key`, the `--identity` file first
  unwraps the sealed identity, which then unwraps the recovery key.
- The snapshot is imported into the profile's running daemon.

## Prune and purge

- Both need a Tier 3 hardware-signed approval unless `--dry-run` is given. There is no `--yes`
  bypass. When nothing matches, no approval is requested.
- Prune keeps the newest `keep` complete pairs per target. Only a stamp with both the `.backup` and
  the `.key.age` file counts as complete, so an incomplete upload can never evict the last
  restorable backup.
- Purge removes only this profile's files. Purging `acme` never touches `acme-prod`.
