# Contributing to Latch

Thank you for contributing to Latch. This guide describes the development environment, verification commands, coding invariants, and review expectations for the workspace.

## Development Environment

### Using Nix (Recommended)

Enter the pinned development shell from the repository root:

```sh
nix develop
```

The Nix shell provides Rust, Cargo, Clippy, `rustfmt`, `pkg-config`, `sqlite`, `openssl`, and `age`. `nix build` and `nix flake check` also wrap binaries with `libfido2`.

### Without Nix

Install the following tools:

- Rust `1.89` or newer (edition `2024`), with `rustfmt` and `clippy`.
- `pkg-config` and a C toolchain (`rusqlite` compiles bundled SQLite in standard Cargo builds).
- `libfido2` command-line tools (`fido2-assert` and `fido2-token`) if you work on `latch-approve-fido2` or local FIDO2 approvals.
- Xcode Command Line Tools (`swiftc`) on macOS if you build `native/latch-se-approver`.

## Verification Commands

Run these checks before opening or updating a pull request:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test -p latch-cli --no-default-features
nix flake check
```

If you edit `native/latch-se-approver/main.swift` on macOS, also verify compilation:

```sh
swiftc -O native/latch-se-approver/main.swift -o /tmp/latch-se-approver
```

## Workspace Invariants

Workspace lints are configured in the root `Cargo.toml` and enforced in CI:

- **No unsafe code outside platform FFI:** The workspace sets `unsafe_code = "forbid"`. Only minimal, audited OS FFI inside `crates/latch-platform` may override this rule.
- **No panicking shortcuts in library or binary code:** Clippy denies `unwrap_used`, `expect_used`, `panic`, `todo`, `dbg_macro`, `string_slice`, `wildcard_enum_match_arm`, `allow_attributes`, and `allow_attributes_without_reason`. Propagate errors explicitly, match enum variants exhaustively, and use safe indexing or slicing.
- **Zeroize secret material:** Keep passwords, tokens, private keys, and decrypted payloads inside zeroized types (`SecretBytes`, `SecretString`, `ZeroizeOnDrop`) with redacted `Debug` implementations. Never log secret values or HTTP request bodies.
- **Fail closed on security checks:** Configuration loading, peer credential verification, process-tree taint checks, signature verification, and vault provider checks must fail closed on ambiguity or error.

## MSRV Policy

The Minimum Supported Rust Version (MSRV) for the workspace is **Rust 1.89** (Rust edition 2024).

CI checks `cargo check --workspace --all-targets --locked` against Rust `1.89` on both Linux and macOS. Do not introduce language features or dependency upgrades that raise the MSRV without calling it out clearly in your pull request description and updating `Cargo.toml`, CI, and `CHANGELOG.md`.

## Wire Schema and Vector Parity Discipline

Latch defines stable v1 wire contracts across `crates/latch-protocol`, the JSON Schemas in `schemas/v1/`, the canonical test vectors in `spec/v1/vectors/`, and the conformance suite in `latch-conformance`.

When you modify any protocol type, capability verb, auth scheme, approval payload, error code, or NDJSON framing rule:

1. Update the Rust types in `crates/latch-protocol`.
2. Update the corresponding JSON Schema definitions in `schemas/v1/`.
3. Update or add canonical test vectors in `spec/v1/vectors/`.
4. Run `latch-conformance` and the full workspace test suite to verify strict parity.
5. Preserve v1 wire compatibility and keep v1 `AuditEvent` serialization frozen so existing hash-chained audit logs remain verifiable.

## Pull Request Expectations

- **Focused changes:** Keep each pull request scoped to one cohesive change or bug fix.
- **Tests for behavior and failure paths:** Include unit or integration tests that exercise both expected behavior and fail-closed rejection paths.
- **Documentation and examples:** Update `docs/STANDARD.md`, `docs/THREAT-MODEL.md`, `examples/`, and `CHANGELOG.md` whenever you add or change user-visible behavior, configuration fields, or security boundaries.
- **No real secrets or personal paths:** Use neutral placeholder values and paths (for example `/run/user/1000/latch/...`, `/var/lib/latch/...`, `/etc/latch/keys/alice`) in all tests, docs, and examples.
- **License:** By submitting a contribution, you agree that your work will be licensed under the MIT License in [LICENSE](LICENSE).
