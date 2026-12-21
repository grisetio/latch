# latch

> **Pre-1.0 Notice (`v1-alpha`):** Latch (`0.1.x`) is alpha software and has not undergone a formal third-party security or cryptographic audit. Review the [Threat Model](docs/THREAT-MODEL.md) and [Security Policy](SECURITY.md) before using it in production.

`latch` is a standalone, open-source agentic secret broker and open authentication standard written in Rust. It keeps credentials out of agent contexts, mediates every use through attenuated, hardware-approved capability leases, and isolates callers at the OS and process-tree level.

## Architecture

Latch implements the [Latch Standard (`v1`)](docs/STANDARD.md) across five decoupled planes. No core crate, wire message, or default path depends on a specific browser, agent harness, password manager, or deployment tool.

1. **Core Broker, Policy, and Audit (`latchd`, `audit-v1`):** Owns the policy engine, monotonic timer-scoped lease table, unified resource addressing (`cap:<id>`, `latch://[<vault>/]<item>/<field>`, and `deadbolt://`), OS peer-credential checks, `(pid, start_time_us)` process-tree taint, and tamper-evident hash-chained JSONL audit log. Optional listeners (`browser.sock`, `ssh-agent.sock`, reverse proxy, forward proxy) bind only when configured.
2. **Agent Plane (`agent.sock` + `latch` CLI, `agent-v1`):** Provides a CLI-first interface with zero target-app coupling. Unmodified programs and SDKs (`curl`, `gh`, `aws`, `git`, `docker`, `ssh`, Python, Node, and Rust clients) work through `*_BASE_URL`, `HTTPS_PROXY`, `SSH_AUTH_SOCK`, ephemeral environment or stdin injection, and standard credential helpers. Remote MCP servers that need OAuth 2.1 work transparently through the HTTP proxy plane.
3. **Browser Plane (`browser.sock`, `browser-v1`):** Serves pull-mode browser automation drivers (Playwright, Puppeteer, and CDP or BiDi controllers) and push-mode browser hosts (including `latch-browser-host` for Chromium and Firefox Native Messaging). Passkey assertions are signed inside `latchd` via `passkey.sign` so private keys never cross `browser.sock`.
4. **Hardware Approval Plane (`approval-v1`):** Dispatches canonical `latch-capability-v1\0` challenges in parallel to pluggable `[[approvers]]` (`local_secure_enclave`, `local_fido2`, `relay_socket`, and `exec`). `latchd` verifies every `es256-der` or `webauthn-es256` signature locally against root-owned `keys_dirs`, committing the first valid signature and cancelling competing approvers.
5. **Vault Provider Plane (`vault-exec-v1` and built-in providers):** Separates secret storage from policy through closed enum dispatch over `local` (XAES-256-GCM SQLite), `bitwarden` (native Bitwarden/Vaultwarden v1 and v2 sync), `deadbolt` (live adapter over Deadbolt's daemon socket), and `exec` (live adapter over an admin-configured helper binary). Live providers are queried on demand and never copy secret values into Latch's SQLite store.

Latch interoperates with Deadbolt across URI references (`deadbolt://`), ephemeral `--broker --route` rules, the `deadbolt` live vault provider, push-mode `latch browser fill` ceremonies, and Native Messaging protocol v6 in `latch-browser-host`.

## Install

### Nix (Recommended)

Build or run directly from the flake:

```sh
nix build github:grisetio/latch --no-link
nix run github:grisetio/latch -- --help
```

Focused package outputs are also available:

- `nix build .#latch-minimal`: daemon and CLI without the optional backup orchestrator (`--no-default-features`).
- `nix build .#latch-helpers`: `git-credential-latch`, `docker-credential-latch`, `latch-browser-host`, and `latch-approve-fido2`.
- `nix build .#latch-se-approver`: opt-in macOS Touch ID / Secure Enclave helper (`aarch64-darwin`).

### Cargo (From Source)

Requires Rust **1.89+** (edition 2024), `pkg-config`, and a C toolchain (for bundled SQLite). Install `libfido2` tools (`fido2-assert`, `fido2-cred`, `fido2-token`) if you use local FIDO2 hardware approvals:

```sh
cargo install --locked --path crates/latch-cli
cargo install --locked --path crates/latch-daemon
cargo install --locked --path crates/latch-helpers
```

On macOS, build the optional Touch ID helper with Xcode Command Line Tools:

```sh
swiftc -O native/latch-se-approver/main.swift -o latch-se-approver
```

### GitHub Releases and Homebrew

Prebuilt tarballs with `SHA256SUMS` are published on GitHub Releases for `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, and `aarch64-apple-darwin` (the macOS tarball includes `latch-se-approver`). Each release also publishes a `latch.rb` Homebrew formula that installs all binaries and depends on `libfido2`.

> **macOS Quarantine Note:** Release binaries are currently unsigned. After downloading and verifying a release tarball on macOS, clear the quarantine attribute before running the binaries:
>
> ```sh
> xattr -dr com.apple.quarantine ./latch-v*-aarch64-apple-darwin
> ```

## Getting Started

Set up a local profile in three steps:

### 1. Initialize your configuration

Run `latch init` to generate a starter `latch.toml`, create `0700` data directories, and stage an approval key if a Touch ID helper or FIDO2 security key is detected (add `--start` to install and start the user service immediately):

```sh
latch init
# Or initialize and start the service in one step:
latch init --start
```

You can also start from one of the annotated configurations in [`examples/`](examples/) (`local-minimal.toml`, `openai-anthropic.toml`, `github-aws.toml`, `bitwarden.toml`, `deadbolt-live.toml`, `exec-vault.toml`, or `fido2-approver.toml`).

### 2. Enroll and install your hardware approval key

`latch init` prints the command for your profile. It does not run `sudo`. By default, `latchd` trusts public keys in the root-owned directory `/etc/latch/keys/<user>`.

**Touch ID on macOS:** Run the printed command as your login user, not as root. For the default profile, it reuses the key that `latch init` just created:

```sh
latch-se-approver enroll --key-file "${XDG_DATA_HOME:-$HOME/.local/share}/latch/se-approver.key" --label latch-personal-touch-id --reuse-existing
```

If you configured the approver yourself and **do not have a key yet**, create and enroll one in a single command:

```sh
latch-se-approver enroll
```

The helper displays a comparison code and uses `sudo` only to install the public key. The resolved helper must be root-owned and non-group/world-writable, and ancestor directories must be root-owned and non-world-writable (sticky-bit protected directories such as `/nix/store` are accepted). If installation fails, keep the local key and use the printed retry command. See the [Touch ID guide](native/latch-se-approver/README.md) for trusted installs, `--json`, and the lower-level `keygen`, `info`, and `approve` commands.

**FIDO2 or a custom `--keys-dir`:** Run the manual `sudo install` commands printed by `latch init` for the staged public JSON file. To register a separate FIDO2 key, use `latch-approve-fido2 enroll --label "Security Key" --out <directory>` and install the resulting `<keyId>.json` in your configured directory.

### 3. Start, unlock, and verify

Start the `personal` profile service (if you did not pass `--start` to `latch init`), unlock the vault, and run diagnostics:

```sh
latch profile start personal
latch vault unlock
latch doctor
```

## Quick Examples

### Run unmodified HTTP tools (base-URL reverse proxy)

When an `http` capability sets `base_url_env`, `latch run` points the child at the loopback reverse proxy with a per-run format-preserving placeholder:

```sh
latch run anthropic.api -- my-cli --model claude-sonnet
```

### Run apps that pin HTTPS endpoints (forward HTTPS MITM)

Use `--proxy` to open a forward HTTPS MITM run grant. Latch writes a `0600` combined OS-plus-session CA bundle (plus a session-CA-only file for Node and Deno), injects standard proxy and CA environment variables, and cleans them up on exit:

```sh
latch run --proxy anthropic.api -- curl -sS https://api.anthropic.com/v1/models
```

### Ephemeral per-run routes (Deadbolt-compatible)

Define an ad-hoc HTTP route without pre-declaring a static capability in `latch.toml`:

```sh
latch run --broker \
  --route 'openai=https://api.openai.com/v1,bearer=latch://OpenAI/field:key,env=OPENAI_API_KEY,base-env=OPENAI_BASE_URL,method=POST,prefix=/chat' \
  -- python eval.py
```

### Direct environment, `.env` template, and stdin injection

Inject resolved `latch://` or `deadbolt://` references into environment variables or stdin for one command while masking leaked values from child output:

```sh
latch run --env API_TOKEN=latch://personal/Example/password -- ./deploy.sh
latch run --env-file .env.tpl -- ./service
latch run --item <ITEM_ID> --stdin -- my-tool login --token-stdin
```

### Render a secret-bearing config file or stdout

`latch inject` resolves `{{ latch://... }}` and `{{ deadbolt://... }}` placeholders. File targets are written atomically at mode `0600` using `O_NOFOLLOW` with metadata tracking so manual edits are never overwritten silently; `-o -` writes the rendered output to stdout:

```sh
latch inject -i config.tpl -o config.json --wait
latch inject -i config.tpl -o - --wait
```

### Push-mode browser sign-in

Ask a registered browser host to sign in on an exact origin without exposing candidate titles, usernames, or passwords to the agent:

```sh
latch browser fill --origin https://app.example.com --purpose "download monthly invoice" --wait
```

### Scoped secondary listeners (local VMs and sandboxes)

Expose an explicit capability allowlist on a dedicated agent socket, reverse proxy (loopback TCP or Unix socket), and optional SSH agent socket without exposing personal logins, browser fill, vault listings, captures, generation, or `admin.sock`:

```toml
[[scoped_listeners]]
name = "workstations"
agent_socket = "/run/latch-vm/agent.sock"
reverse_proxy_socket = "/run/latch-vm/reverse-proxy.sock"
advertised_reverse_proxy_addr = "127.0.0.1:19180"
capabilities = ["latch.probe", "hf", "sparks.dsgb10", "sparks.gigi", "tailscale.read"]
```

### Hardware-approved scoped fleet propagation (remote Linux workstations)

Provision or refresh only a remote workstation's capability slice from an unlocked host over SSH, gated by hardware `signed_approval` (Touch ID or T3 elevation) and sealed directly to a one-time P-256 ECDH key held in the target `latchd`. Configure remote workstations with `vault.backend = "local"` and `unseal_mode = "ephemeral"` so secrets live only in memory and never require Bitwarden credentials or passwords on the remote host:

```sh
latch fleet propagate lathe
```

### Terminal hardware approval

Approve a pending request interactively from a terminal (for example when a FIDO2 key requires a PIN):

```sh
latch approve <REQUEST_ID>
```

### Git, Docker, and browser Native Messaging helpers

Configure Git to use `git-credential-latch`:

```sh
git config --global credential.helper latch
```

Configure Docker (`~/.docker/config.json`) to use `docker-credential-latch`:

```json
{
  "credsStore": "latch"
}
```

Install Native Messaging manifests for `latch-browser-host` (registered as `dev.latch.browser`, separate from `anomaly.deadbolt.browser`) across Chrome, Chromium, Brave, Edge, or Firefox:

```sh
latch-browser-host install-manifest --browser chrome --extension-id <CHROMIUM_EXTENSION_ID>
latch-browser-host install-manifest --browser firefox --extension-id addon@example.org
latch-browser-host install-manifest --browser all --extension-id <CHROMIUM_EXTENSION_ID> --extension-id addon@example.org
```

## Open Standard and Conformance

Latch publishes its wire contracts, JSON Schemas, golden test vectors, and conformance runner for third-party brokers, browser adapters, hardware approvers, and `exec` vault helpers:

- [Latch Standard Specification (`docs/STANDARD.md`)](docs/STANDARD.md)
- [Wire JSON Schemas (`schemas/v1/`)](schemas/v1/)
- [Canonical Test Vectors (`spec/v1/vectors/`)](spec/v1/vectors/)
- [Conformance Runner (`crates/latch-conformance`)](crates/latch-conformance)
- [Example Configurations (`examples/`)](examples/)
- [Threat Model (`docs/THREAT-MODEL.md`)](docs/THREAT-MODEL.md)
- [Security Policy (`SECURITY.md`)](SECURITY.md)
- [Contributing Guide (`CONTRIBUTING.md`)](CONTRIBUTING.md)
- [Third-Party Notices (`THIRD_PARTY_NOTICES.md`)](THIRD_PARTY_NOTICES.md)

## Workspace Crates

Every Rust crate enforces `#![forbid(unsafe_code)]` except minimal audited OS FFI in `crates/latch-platform`:

- **`crates/latch-protocol`:** Shared NDJSON wire protocol for `agent.sock`, `browser.sock`, `admin.sock`, `latch-approval-v1`, and `vault-exec-v1`; `CapVerb`, `AuthScheme`, `CapId`, and `DecisionCode` types; value-free catalog and metadata structs; actionable `latch:` error formatting; and the `latch-capability-v1\0` verifier (`es256-der` and `webauthn-es256`).
- **`crates/latch-crypto`:** Zeroized `SecretBytes` and `SecretString` containers, Bitwarden v1 and v2 cryptography, WebAuthn assertion signing, RFC 6238 TOTP, OpenSSH RSA and hybrid `ssh-mldsa44-ed25519` keys, and the AAD-authenticated XAES-256-GCM SQLite vault store.
- **`crates/latch-platform`:** Daemon startup hardening (`RLIMIT_CORE=0`, `PT_DENY_ATTACH` on macOS, `PR_SET_DUMPABLE=0` on Linux), kernel peer-credential verification, `(pid, start_time_us)` process-tree taint with Linux `PR_SET_CHILD_SUBREAPER`, root-owned key directory checks, and master key unsealers.
- **`crates/latch-policy`:** Separated static and dynamic capability tables, parent-child attenuation, opaque 256-bit constant-time lease tokens, monotonic TTLs, cascading revocation, denial cooldowns, canonical HTTP and origin matchers, browser and passkey lease bindings, and the `audit-v1` hash-chained JSONL audit ledger.
- **`crates/latch-proxy`:** Reverse HTTP proxy (`/_run/<token>/<prefix>`) and forward HTTPS MITM proxy (`hyper` 1, `rustls`, per-session `rcgen` CA) with `RunProxyGrant` isolation, format-preserving placeholders, dial-time SSRF protection, outbound leak blocking, streaming response redaction, OAuth 2.1 capture, and protocol signers (AWS SigV4, OCI RSA-SHA256, GitHub App, Tailscale OAuth).
- **`crates/latch-ssh`:** OpenSSH `ssh-agent` server (`SSH_AUTH_SOCK`) with `session-bind@openssh.com` host-key allowlists, `allow_sshsig` separation, RSA-SHA2 and hybrid `ssh-mldsa44-ed25519` signing, and audit integration.
- **`crates/latch-bitwarden`:** Async Bitwarden and Vaultwarden HTTP sync client supporting prelogin, API key and password grants, collection and folder scoping, and conflict-checked writes.
- **`crates/latch-vault`:** Closed enum-dispatched `VaultProvider` registry (`local`, `bitwarden`, `deadbolt`, `exec`), `Mirrored` vs `Live` storage enforcement, `latch://` and `deadbolt://` URI parser, and service-credential exclusion.
- **`crates/latch-backup`:** Optional multi-target encrypted backup engine (`ssh`, `rclone`, `local`) with post-quantum `age` recipient verification and handover export. Enabled by default in `latch-cli` behind the `backup` feature and excluded in `latch-minimal`.
- **`crates/latch-helpers`:** Standalone ecosystem binaries: `git-credential-latch`, `docker-credential-latch`, `latch-browser-host`, and `latch-approve-fido2`.
- **`crates/latch-conformance`:** Standard conformance suite (`latch-conformance`) validating offline golden vectors, JSON Schemas, and live broker, browser, approver, and `exec` vault targets.
- **`crates/latch-daemon` (`latchd`):** Core broker daemon hosting `agent.sock`, `admin.sock`, optional `browser.sock` and `ssh-agent.sock`, optional HTTP proxies, blind secret capture and generation, parallel `[[approvers]]` fan-out, and live `latch.toml` reload.
- **`crates/latch-cli` (`latch`):** Synchronous CLI for agents and administrators (`init`, `catalog`, `status`, `items`, `logins`, `request`, `wait`, `run`, `inject`, `browser fill`, `approve`, `alias onboard`, `capture`, `generate`, `reauth`, `doctor`, `audit verify`, `vault`, `lease`, `profile`, `secret`, `fleet`, `backup`).
- **`native/latch-se-approver`:** Standalone macOS Swift helper storing a zero-entitlement CryptoKit Secure Enclave P-256 signing key in a `0600` file and prompting Touch ID over `latch-approval-v1`.

## Build and Verify

### With Nix

```sh
# Full workspace binaries
nix build --no-link

# Focused package outputs
nix build .#latch-minimal --no-link
nix build .#latch-helpers --no-link
nix build .#latch-conformance --no-link
nix build .#latch-se-approver --no-link   # macOS (aarch64-darwin)

# Full flake checks
nix flake check
```

### With Cargo

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test -p latch-cli --no-default-features
```

## License

MIT. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
