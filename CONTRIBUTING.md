# Contributing to Latch

This guide covers the development environment, verification commands, workspace invariants, and pull request expectations for `latch`. See [AGENTS.md](AGENTS.md) for the complete workspace invariant checklist.

## Development Environment

### Using Nix (Recommended)

Enter the pinned development shell from the repository root:

```sh
nix develop
```

The Nix shell provides `rustc`, `cargo`, `clippy`, `rustfmt`, `pkg-config`, `sqlite`, `libfido2`, `age`, `just`, `actionlint`, `shellcheck`, `nixfmt`, `ast-grep`, and `check-comments`. `nix build` builds optimized release outputs and wraps `latch` and `latch-approve-fido2` with `libfido2`, while `nix flake check` runs debug workspace tests plus formatting, workflow, and comment checks.

### Without Nix

Install the following tools:

- Rust `1.89` or newer (edition `2024`), with `rustfmt` and `clippy`.
- `pkg-config` and a C toolchain (`rusqlite` compiles bundled SQLite in standard Cargo builds).
- `libfido2` command-line tools (`fido2-assert`, `fido2-cred`, and `fido2-token`) if you work on `latch-approve-fido2` or local FIDO2 approvals.
- `just`, `shellcheck`, `actionlint`, and `nixfmt` to run `just fmt-check`, `just lint`, and `just test` locally. `just comments` and `just check` invoke `check-comments`, which requires Nix (`nix develop` or `nix run .#check-comments`).
- Xcode Command Line Tools (`swiftc`) on macOS if you build `native/latch-se-approver`.

## Verification Commands

Use the root `Justfile` entrypoints before opening or updating a pull request:

```sh
just check
nix flake check
```

Individual `Justfile` targets:

- `just fmt`: Format Rust, Nix, and checked files.
- `just fmt-check`: Verify formatting without modifying files.
- `just comments`: Enforce the zero-comment code policy.
- `just lint`: Run Clippy (`-D warnings`), `shellcheck`, and `actionlint`.
- `just test`: Run the workspace test suite with concise output (`just test --verbose` prints full test output).

If you edit `native/latch-se-approver/main.swift` on macOS, also verify compilation:

```sh
swiftc -O native/latch-se-approver/main.swift -o /tmp/latch-se-approver
```

## Workspace Invariants

Workspace lints are configured in the root `Cargo.toml` and enforced in CI:

- **Zero comments in code and config files:** Source and configuration files (`*.rs`, `*.swift`, `*.nix`, `*.sh`, `*.toml`, `*.yml`, `*.yaml`, `Justfile`) must contain zero comments. Only line-1 `#!` shebangs and `#![doc = include_str!("../README.md")]` in `crates/latch-protocol/src/lib.rs` are exempt. Put design intent and invariants in `AGENTS.md` or adjacent `README.md` files, and put CLI help text in clap attributes.
- **No unsafe code outside platform FFI:** Workspace lints set `unsafe_code = "deny"`. Every crate except `crates/latch-platform` adds `#![forbid(unsafe_code)]`. `crates/latch-platform` isolates minimal, audited OS FFI behind `#[expect(unsafe_code, reason = "...")]`.
- **No panicking shortcuts in library or binary code:** Clippy denies `unwrap_used`, `expect_used`, `panic`, `todo`, `dbg_macro`, `string_slice`, `wildcard_enum_match_arm`, `allow_attributes`, and `allow_attributes_without_reason`. Propagate errors explicitly, match enum variants exhaustively, and avoid byte-index string slicing.
- **Zeroize secret material:** Keep passwords, tokens, private keys, and decrypted payloads inside zeroized types (`SecretBytes`, `SecretString`, `Zeroizing`, `ZeroizeOnDrop`) with redacted `Debug` implementations. Never log secret values or HTTP request bodies.
- **Fail closed on security checks:** Configuration loading, peer-credential verification, process-tree taint checks, signature verification, and vault provider checks must fail closed on ambiguity or error.

## MSRV Policy

The Minimum Supported Rust Version (MSRV) for the workspace is **Rust 1.89** (Rust edition `2024`).

CI runs `cargo check --workspace --all-targets --locked` against Rust `1.89` on both Linux and macOS. Do not introduce language features or dependency upgrades that raise the MSRV without calling out the change in your pull request and updating `Cargo.toml`, CI, and `CHANGELOG.md`.

## Protocol, Schema, and Vector Parity

Latch defines stable v1 wire contracts across `crates/latch-protocol`, the JSON Schemas in `schemas/v1/`, the canonical test vectors in `spec/v1/vectors/`, and the conformance runner in `latch-conformance`.

When you modify any protocol type, capability verb, auth scheme, approval payload, error code, or NDJSON framing rule:

1. Update the Rust types in `crates/latch-protocol`.
2. Regenerate the JSON Schemas with `cargo run -p latch-conformance -- --generate-schemas --out schemas/v1`.
3. Update or add canonical test vectors in `spec/v1/vectors/`.
4. Run `cargo run -p latch-conformance -- --vectors` and `just check` to verify strict parity.
5. Keep `v: 1` changes strictly additive and keep `audit-v1` `AuditEvent` serialization frozen so historical hash-chained audit logs remain verifiable.

## Pull Request Expectations

- **Focused changes:** Scope each pull request to one cohesive change or bug fix.
- **Tests for behavior and failure paths:** Add unit or integration tests covering both expected behavior and fail-closed rejection paths.
- **Documentation and examples:** Update `docs/STANDARD.md`, `docs/THREAT-MODEL.md`, `examples/`, `examples/README.md`, and `CHANGELOG.md` whenever you change user-visible behavior, configuration fields, or security boundaries.
- **No real secrets or personal paths:** Use neutral placeholders (such as `alice`, `workstation`, `/run/user/1000/latch/...`, `/var/lib/latch/...`, `/etc/latch/keys/alice`) in all tests, docs, and examples.
- **License:** By submitting a contribution, you agree that your work is licensed under the MIT License in [LICENSE](LICENSE).
