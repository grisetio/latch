# Latch Example Configurations

Each file in `examples/` is a complete `config_version = 2` configuration for `latchd`. Because code and config files in this repository carry zero comments, this guide documents what each example configures and how to run it.

Every `examples/*.toml` file is parsed and validated by `crates/latch-daemon/tests/examples_valid.rs`, which checks `DaemonConfig::load_from_str`, builds every catalog rule, and validates every `auth_scheme`. That same test suite runs `sh -n` on `examples/exec-vault-helper.sh`.

## `local-minimal.toml`

Minimal local-only broker configuration.

- Uses the built-in encrypted local SQLite vault (`backend = "local"`).
- Binds only the two required sockets: `agent.sock` and `admin.sock`.
- Declares one `exec` capability (`example.cli`) that injects `EXAMPLE_API_TOKEN` into one child command under `signed_approval` (TTL `300s`, max `5` uses).

## `bitwarden.toml`

Mirrored Bitwarden or Vaultwarden configuration with browser fill and periodic sync.

- Uses `backend = "bitwarden"` with `allowed_folder_ids`, `capture_folder_id`, and `login_folder_id`.
- Credentials and API secrets never live in `latch.toml`; authenticate with `latch vault sync`.
- Keeps `allowed_collection_ids = []` so sync never unwraps organization RSA keys.
- Binds `browser.sock` and the loopback reverse proxy (`127.0.0.1:8788`), enables `allow_vault_browser_fill = true` under `default_browser_fill_tier = "signed_approval"`, and sets `auto_sync_interval_secs = 300`.
- Declares `cloudflare.dns.read`, an `auto` read-only `http` (`bearer`) capability backed by a synced Bitwarden item.

## `deadbolt-live.toml`

Live Deadbolt vault provider over Deadbolt's local Unix daemon socket (`daemon.sock`).

- Registers a `[[vaults]]` entry with `kind = "deadbolt"` as the default vault while keeping `[vault] backend = "local"` for daemon metadata.
- Queries Deadbolt on demand without copying secret values into Latch's local SQLite store.
- Resolves secrets through URI references rather than static local database bindings:

```sh
latch run --env API_TOKEN=deadbolt://Example/password --wait -- ./tool

latch run --broker \
  --route 'example=https://api.example.com/v1,bearer=deadbolt://Example/field:api_key,env=EXAMPLE_API_KEY,base-env=EXAMPLE_BASE_URL,method=GET,method=POST' \
  --wait -- ./tool
```

## `exec-vault.toml` and `exec-vault-helper.sh`

Live `exec` vault provider speaking the `vault-exec-v1` stdio JSON protocol.

- Registers a `[[vaults]]` entry with `kind = "exec"`, `id = "ops"`, and `command = "/usr/local/lib/latch/exec-vault-helper.sh"`.
- Before every run, `latchd` verifies that `command` is an absolute path to a regular, executable file owned by root or the daemon UID, not group- or world-writable (`0755` or `0700`), and reached only through trusted non-writable ancestor directories.
- Install the reference helper before starting `latchd` with this configuration:

```sh
sudo install -d -o root -m 0755 /usr/local/lib/latch
sudo install -o root -m 0755 examples/exec-vault-helper.sh /usr/local/lib/latch/exec-vault-helper.sh
```

- Resolve live items on demand via `latch://` URI references:

```sh
latch run --env API_KEY=latch://ops/demo-service/field:api_key --wait -- ./tool

latch run --broker \
  --route 'demo=https://api.example.com/v1,bearer=latch://ops/demo-service/field:api_key,env=DEMO_API_KEY,base-env=DEMO_BASE_URL,method=GET,method=POST' \
  --wait -- ./tool
```

### `exec-vault-helper.sh` contract

`examples/exec-vault-helper.sh` is a reference POSIX `/bin/sh` helper implementing `vault-exec-v1`. It reads one compact JSON line from stdin and writes one JSON response object to stdout:

- List metadata: `{"v":1,"op":"list"}`
- Resolve one field: `{"v":1,"op":"resolve","item":"<id or title>","field":"password|username|totp|field:<name>"}`

All returned values in `exec-vault-helper.sh` are static placeholders for testing and reference only, including the standard RFC 6238 documentation TOTP seed (`JBSWY3DPEHPK3PXP`). Replace the `list` and `resolve` branches with lookups against your external secret store.

## `fido2-approver.toml`

Hardware approval configuration using a local FIDO2/CTAP2 security key (`local_fido2`).

- Verifies enrolled public keys from root-owned `/etc/latch/keys/alice/<keyId>.json` and rejects backup-eligible synced passkeys (`allow_synced_passkeys = false`).
- Auto-discovers the security key via `fido2-token -L` when `device` is omitted; add `device = "/dev/hidraw0"` on `[[approvers]]` to pin a specific HID device path.
- In headless daemon mode, `latch-approve-fido2` omits `-v` so `latchd` never blocks waiting for a TTY PIN prompt. If your token requires a PIN, complete the pending request interactively in a terminal with `latch approve <request_id>`.
- Declares two single-use `signed_approval` capabilities: `prod.deploy.api` (`http`, `bearer`) and `prod.ssh.bastion` (`ssh`, requiring `session-bind@openssh.com` with `ssh_allow_sshsig = false`).

## `se-approver.toml`

Standalone macOS hardware approval configuration demonstrating parallel fan-out across `local_fido2` and `local_secure_enclave`.

- Pairs a `local_fido2` security key approver with a `local_secure_enclave` approver pointing at `latch-se-approver` and its `0600` `key_file`.
- When a `signed_approval` request arrives, `latchd` dispatches the canonical challenge to both approvers in parallel, commits the first valid hardware signature, and cancels the competing approver immediately.
- See [`native/latch-se-approver/README.md`](../native/latch-se-approver/README.md) for key enrollment and root installation steps.

## `github-aws.toml`

Protocol signer configuration for GitHub App (`github.app`) and AWS SigV4 (`aws.sigv4`) over the forward HTTPS MITM proxy.

- Enables both `reverse_proxy_addr` and `forward_proxy_addr`, with `forward_mitm = true` on all four capabilities.
- Separates read and write access: `github.repo.read` and `aws.s3.read` use `approval_tier = "auto"`, while `github.repo.write` and `aws.s3.write` require `signed_approval` via `local_fido2` with `default_max_uses = 10`.
- Pins `aws_allowed_regions` per capability so `aws.s3.write` stays restricted to `us-east-1`.

## `openai-anthropic.toml`

OpenAI (`bearer`) and Anthropic (`header` on `x-api-key`) HTTP proxy configuration.

- Supports both base-URL reverse proxy mode (`latch run openai.api -- ...`) and forward HTTPS MITM mode (`latch run --proxy anthropic.api -- ...`).
- Uses per-run format-preserving placeholders (`sk-latch-` and `sk-ant-latch-`) so unmodified SDKs pass client-side key format checks without ever seeing the raw API key.
