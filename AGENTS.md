# AGENTS.md

Workspace rules and invariants for `latch`. Read this file before editing code or running checks.

## Workspace Map

- `crates/`: 13 Rust crates (`latch-protocol`, `latch-crypto`, `latch-platform`, `latch-policy`, `latch-bitwarden`, `latch-vault`, `latch-proxy`, `latch-ssh`, `latch-backup`, `latch-daemon`, `latch-cli`, `latch-helpers`, `latch-conformance`).
- `native/latch-se-approver/`: Standalone macOS Swift helper for Touch ID and Secure Enclave approvals.
- `schemas/v1/`: Generated JSON Schemas for the v1 wire contracts.
- `spec/v1/vectors/`: Golden test vectors for offline conformance checks.
- `examples/`: Validated sample configurations and the POSIX `vault-exec-v1` helper script.
- `tools/comment-check/`: AST-based zero-comment verifier run by `just comments`.

## Task Entrypoints

Use the root `Justfile` for local tasks and enter the pinned toolchain with `nix develop`:

- `just fmt`: Format Rust, Nix, and checked files.
- `just fmt-check`: Verify formatting without modifying files.
- `just comments`: Enforce the zero-comment code policy across tracked source and config files.
- `just lint`: Run Clippy (`-D warnings`), `shellcheck`, and `actionlint`.
- `just test`: Run the workspace test suite with concise output (`just test --verbose` prints full output).
- `just check`: Run full local validation (`fmt-check`, `comments`, `lint`, `test`).
- `nix flake check`: Run Nix debug workspace tests plus formatting, workflow, and comment checks (use `nix build` for optimized release packages).

## Zero-Comment Code Policy

Code and config files (`*.rs`, `*.swift`, `*.nix`, `*.sh`, `*.toml`, `*.yml`, `*.yaml`, `Justfile`) must contain zero comments. Only two exemptions apply:

1. A line-1 `#!` shebang on executable scripts.
2. `#![doc = include_str!("../README.md")]` in `crates/latch-protocol/src/lib.rs`.

Record intent, invariants, and trade-offs in `AGENTS.md` and adjacent `README.md` files. Place CLI help text in clap `#[command(about = ..., long_about = ...)]` and `#[arg(help = ..., long_help = ...)]` attributes rather than doc comments.

## Hard Workspace Invariants

### Toolchain and Lints

- MSRV is Rust `1.89`, edition `2024`.
- Workspace lints deny `unsafe_code`. Every crate except `crates/latch-platform` adds `#![forbid(unsafe_code)]`; `latch-platform` isolates audited OS FFI behind `#[expect(unsafe_code, reason = "...")]`.
- Workspace Clippy denies `unwrap_used`, `expect_used`, `panic`, `todo`, `dbg_macro`, `string_slice`, `wildcard_enum_match_arm`, `allow_attributes`, and `allow_attributes_without_reason`.

### Secret Buffers

- Read NDJSON lines into fixed-size zeroizing buffers; never use `BufReader` on secret-bearing streams.
- Never propagate raw `serde` or `toml` error strings that can quote secret input.
- Use flat structs instead of serde tagged enums for secret payloads.
- Reserve full capacity before assembling secrets so reallocations do not leave copies behind.
- Store secrets in `SecretBytes`, `SecretString`, `Zeroizing`, or `ZeroizeOnDrop` types with redacted `Debug`.

### Lock Discipline and Child Processes

- Acquire the capability table lock before the pending approval lock.
- Never hold synchronous locks across network I/O or approval waits; re-read policy, enrolled keys, and vault state after every await.
- Keep approver stdin open until the reply arrives because EOF signals cancellation.
- Feed child stdin on a dedicated thread to avoid pipe deadlocks.
- Write `age -o` output to a pre-created `0600` temp file.

### Test Harness and Nix Packaging

- The re-exec test helper in `crates/latch-platform` checks for an explicit marker because `libtest` exits `0` when a filter matches zero tests.
- `x86_64-darwin` is unsupported.
- Linux Nix tests run inside `bubblewrap` so `/` and `/bin/sh` belong to the build user for `exec` provider ancestor checks.
- Keep `latchd` unwrapped so sibling lookup next to `current_exe()` resolves `latch-approve-fido2`.
- Keep `latch-se-approver` opt-in so default packages stay pure Rust.

## Protocol, Schema, Vector, and Example Parity

- Regenerate wire schemas with `latch-conformance --generate-schemas --out schemas/v1` whenever `crates/latch-protocol` wire types change.
- Validate schemas and golden vectors with `latch-conformance --vectors`.
- Keep `v: 1` wire changes strictly additive and keep the `audit-v1` `AuditEvent` field order and SHA-256 hash derivation permanently frozen.
- Keep every `examples/*.toml` and `examples/exec-vault-helper.sh` valid; `crates/latch-daemon/tests/examples_valid.rs` checks both in CI.

## Public Repository Hygiene

Never commit private tool names, personal usernames, personal hostnames, or real secrets. Use neutral placeholders (`alice`, `workstation`, `/run/user/1000/latch/...`, `/var/lib/latch/...`, `/etc/latch/keys/alice`) in all tests, docs, and examples.
