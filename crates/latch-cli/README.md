# latch-cli

The `latch` binary: a synchronous NDJSON client of `latchd` for agents (`agent.sock`) and
administrators (`admin.sock`). Run `latch --help` for every command.

## Modules

| Module | Role |
| --- | --- |
| `main.rs` | Clap definitions, dispatch, and output. |
| `client.rs` | NDJSON client and the held run connection. |
| `run.rs` | `latch run` and the masked child runner. |
| `inject.rs` | `latch inject` template rendering. |
| `approve.rs` | `latch approve` hardware signing. |
| `generate.rs` | `latch generate`. |
| `init.rs` | `latch init`. |
| `profile.rs`, `service.rs` | Profile lifecycle and the launchd or systemd service. |
| `sops.rs` | `latch secret import-sops`. |

The `backup` feature (on by default) builds `latch backup` and remote backup purging on
`latch-backup`. Without it, `latch profile destroy` refuses before it asks for an approval, so a
profile's backups are never left behind.

## latch run

- Every source opens one daemon-owned run grant (`run_open`) on one held `agent.sock`
  connection. Sources are capabilities, `--broker --route`, `--env NAME=latch://...`,
  `--env-file`, `--capture`, `--item`, and `<CAP> --stdin`.
- The grant is tied to that connection, not to a session string or PID. If this process exits
  or crashes, the socket closes, and `latchd` revokes the grant and releases the taint.
- `run_begin` registers this process as the taint root before the child spawns. `run_close` is
  always sent, even when the delivery is refused, `run_begin` fails, or the command cannot spawn.
- Delivery mode mismatch: `latchd` must honor the requested delivery and source. A daemon that
  ignored them, for example after version skew, could put a stdin secret into the environment,
  the reverse, or release nothing. The CLI refuses to run the command in any of those cases.
- A variable set twice in the child environment is refused, never silently shadowed.
- The child never inherits `LATCH_LEASE_TOKEN`.
- Stdout and stderr are masked against every released secret and the per-run proxy token, in
  raw, URL-encoded, base64, and JSON-escaped forms. The masker holds a 100 ms tail across chunk
  boundaries.
- A stdin secret is written on its own thread, so a large secret or a child that never reads
  stdin cannot deadlock the output pumps. The CLI never blocks on a grandchild that keeps stdin
  open.
- Replies that carry released secrets are read straight into a zeroizing buffer.

`NO_PROXY` merge order. The child sees one list, set as both `NO_PROXY` and `no_proxy`:

1. the run's own `NO_PROXY`, then its `no_proxy` (from `latchd` or `--env`);
2. the caller's ambient `NO_PROXY`, then ambient `no_proxy`;
3. loopback: `127.0.0.1,localhost,::1`.

Blank entries and repeats are dropped. Loopback must bypass any ambient proxy in base-URL mode,
and the run proxy itself in forward mode.

## LATCH_LEASE_TOKEN scope

An ambient `LATCH_LEASE_TOKEN` belongs to a capability lease. `latch run --capture` and
`latch run --item` accept a lease only from an explicit `--lease` flag. When clap fills `--lease`
from the environment for those sources, the value is discarded.

## latch inject

- A rendered file is recorded in `<data_dir>/injected.json` by `(dev, ino, mtime, sha256)`. A
  later render replaces only a file whose identity still matches its record. A file the user
  created or edited is never overwritten without `--force`.
- Updates take an exclusive lock on `injected.json.lock`, because the state file is replaced by
  rename on every save. Each update reloads the records and merges its own, so concurrent
  renders never lose a record.
- The overwrite check runs twice. The first check runs before an approval is requested. The
  second runs right before replacing, under the lock, against the latest records. The file may
  have changed during the approval wait, or another render may have written it.
- Output is written to a fresh `0600` sibling file (`O_EXCL | O_NOFOLLOW`), synced, and renamed
  into place. The final path component must not be a symlink.
- Only `{{ latch://... }}` and `{{ deadbolt://... }}` placeholders are rendered. Other `{{ ... }}`
  templates are left untouched.

## latch approve

- There is no unsigned yes or no path. Without a valid signature, nothing is delivered.
- Signers: an enrolled `webauthn-es256` key through `fido2-assert`, or a line-protocol approver
  (the Secure Enclave helper or a configured `exec` approver).
- On macOS, a configured Secure Enclave approver wins unless FIDO2 flags are passed. On other
  platforms, FIDO2 is preferred, and a non-WebAuthn ES256 key needs an explicit `--approver-bin`.
- The approver's stdin stays open until its reply is read. `latch-se-approver` treats stdin EOF
  as cancellation and dismisses Touch ID.

## Profiles

- `latch.toml` resolution: `--config`, then `LATCH_CONFIG` (for `personal` only), then the
  profile's standard path under `XDG_CONFIG_HOME`.
- Destructive profile and backup actions need a Tier 3 hardware-signed approval through
  `admin.sock`. Candidate sockets are tried in order: an explicit `--admin-socket`, the profile's
  own `admin.sock`, then the `personal` daemon when the profile daemon is stopped. Approval is
  never bypassed.
- `profile destroy` stops the service, purges every remote backup target, overwrites and unlinks
  the local profile key, then removes the local directories.
- A crypto-shred key is held in memory until the full profile config validates. Only then are
  the directories and files written.
