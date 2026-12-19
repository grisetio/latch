# latch-platform

OS-facing code shared by Latch programs: profile paths, daemon process hardening, Unix peer
credentials, socket binding, process-tree taint, approval key directory checks, and vault master
key unsealers.

## Unsafe code

This is the only workspace crate that may contain `unsafe`. The workspace sets
`unsafe_code = "deny"`, and every other crate root adds `#![forbid(unsafe_code)]`. Here, each OS
call that needs `unsafe` carries its own `#[expect(unsafe_code, reason = "...")]`, so every
exception is local and reviewed.

## Profile paths

- A profile name is one ASCII path component matching `^[a-z0-9][a-z0-9_-]{0,31}$`.
- `personal` is the only profile whose files live directly under the Latch roots. Named profiles
  add `profiles/<name>`.
- Building `ProfilePaths` does no filesystem I/O.
- The user directory name comes from `USER`, then `LOGNAME`, then `id -un`, then the effective
  UID.
- Client socket choice: an explicit flag wins. Only `personal` reads the ambient socket variable.
  Every profile then reads its own configuration before it falls back to its default socket. The
  flag and the variable are passed separately, even when the argument parser merges them.

## Sockets

- `bind_unix_socket_secure` never exposes a socket with default umask permissions. It binds
  inside a private `0700` staging directory, sets the mode and optional group, then renames the
  socket into place.
- macOS limits `sun_path` to 104 bytes. Staging is used only when the staged path stays under 96
  bytes. Otherwise the socket is bound in place.
- Socket directories are `0700`, or `0750` when a group is configured.
- Peer identity comes from the kernel: `LOCAL_PEERCRED`, `LOCAL_PEERPID`, and `LOCAL_PEERTOKEN`
  on macOS, and `SO_PEERCRED` on Linux.

## Process hardening

- `harden_process` disables core dumps, blocks debugger attachment (`PT_DENY_ATTACH` on macOS,
  `PR_SET_DUMPABLE` on Linux), and scrubs inherited environment variables.
- Call it on the main thread before any worker thread starts, unless `skip_env_scrub` is set.

## Process-tree taint

- Callers are identified by PID plus process start time. Start times are local to one host and
  one boot.
- Concurrent runs can share a root. Ending one run must not clear the others.
- A lookup takes one snapshot for the caller's UID and never holds the table lock during OS
  calls.
- A subreaper may adopt a child. The walk spends one lookup to verify the new parent's lifetime
  and follows it, even after repeated exits.
- Cleanup removes roots that exited or whose PID was recycled. Permission errors and transient
  errors keep the taint.
- On Linux, `/proc/<pid>/stat` is parsed after the closing parenthesis of `comm`, because `comm`
  can contain any bytes. Field 3 is the state, field 4 the parent PID, and field 22 the start
  tick. Only those numeric fields must be ASCII.
- On Linux, the caller of the subreaper helper must reap adopted descendants.

## Key directories

`verify_root_owned_dir` requires a real directory, not a symlink, that is not group-writable or
world-writable. The directory and every enrolled `.json` key file must be owned by root. A test
flag relaxes only the root ownership rule.

## Unsealers

- `AgeSeUnsealer` runs `age -d -i <se_identity> <sealed_key_file>`, so `age-plugin-se` asks for
  Touch ID and the Secure Enclave on macOS.
- `PassphraseUnsealer` serves headless Linux. It seals the master key with an Argon2id-derived key
  and XAES-256-GCM.
- `MemoryUnsealer` is for tests and ephemeral instances.

## Tests that change kernel state

Linux tests that change process-wide kernel state run in a fresh copy of the test binary. The
parent re-executes itself with `--exact <test> --nocapture` and sets
`LATCH_PLATFORM_TEST_CHILD=<test>`. The child runs the check and prints `completed <test>`. The
parent requires both a successful exit and that marker, because libtest also exits successfully
when a filter matches no test.
