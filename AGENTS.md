# Repository Rules

- Drive builds, checks, formatting, and tests via `Justfile` (`just check`, `just test`, `just test --verbose`).
- Keep test entrypoints concise by default, preserve exit status and full diagnostics on failure, and provide `--verbose`.
- Keep `crates/latch-protocol`, `schemas/v1/`, and `spec/v1/vectors/` in parity, and keep v1 `AuditEvent` serialization frozen.
- Zeroize secret material with redacted `Debug` implementations, and fail closed on security checks.
- Make one atomic commit per task, staging only task-owned hunks; report overlap that blocks isolation.
