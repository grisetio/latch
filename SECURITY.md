# Security Policy

## Pre-1.0 Security Notice

Latch (`0.1.x`) is pre-1.0 alpha software and has not undergone a formal third-party security or cryptographic audit. Review the [Threat Model](docs/THREAT-MODEL.md) and evaluate the trust boundaries before deploying Latch in production environments.

## Supported Versions

| Version | Supported | Notes |
| --- | --- | --- |
| `0.1.x` | Yes | Pre-1.0 alpha; receives security fixes on `main` |
| `< 0.1.0` | No | Unsupported |

## Reporting a Vulnerability

Report security vulnerabilities privately through GitHub Security Advisories:

https://github.com/grisetio/latch/security/advisories/new

Do not open public GitHub issues, pull requests, or discussions for suspected security bugs.

Include as much detail as you can so we can reproduce and fix the issue quickly:

- The affected release tag or commit SHA.
- The component or plane involved (for example `latchd`, `latch-protocol`, `latch-proxy`, `latch-vault`, `latch-helpers`, or `latch-se-approver`).
- Steps to reproduce, configuration snippets, or a minimal proof of concept.
- Your assessment of the impact and any suggested mitigation.

## Response Expectations

- **Acknowledgement:** Best-effort acknowledgement within 3 business days.
- **Triage:** Initial assessment of severity and scope within 7 days.
- **Remediation and disclosure:** We will coordinate a fix and disclosure date with the reporter before publishing a security advisory.

## Security Scope

The security boundaries, trust assumptions, and known residual risks are specified in [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).

### In Scope

- Secret confinement across `agent.sock`, `browser.sock`, `admin.sock`, `ssh-agent.sock`, and child processes started by `latch run`.
- Policy enforcement, capability attenuation, lease expiry, revocation, and denial cooldowns.
- Verification of hardware signatures (`es256-der` and `webauthn-es256`) under `latch-capability-v1\0` and checks on enrolled key directories.
- Enforcement of kernel peer credentials and process-tree taint keyed by `(pid, start_time_us)`.
- Isolation in the HTTP reverse proxy and forward HTTPS MITM proxy, placeholder swaps, dial-time SSRF checks, outbound leak scanning, and response redaction.
- Vault encryption at rest (XAES-256-GCM), Bitwarden cipher verification, KDF floor enforcement, and isolation between mirrored and live vault providers.
- Security checks in `git-credential-latch`, `docker-credential-latch`, `latch-browser-host`, `latch-approve-fido2`, and `latch-se-approver`.
- Hash-chain integrity of the JSONL audit ledger.

### Out of Scope

Issues that fall under the explicit out-of-scope boundaries and documented residual risks in Section 3 of [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) are generally excluded:

- Compromise of the host kernel or root account running `latchd`.
- Physical or side-channel extraction of keys from host RAM while a vault is unlocked.
- Misbehavior by an upstream API that legitimately receives an authorized token on an allowlisted route.
- On macOS, a secret-bearing child process under `latch run` that double-forks and calls `setsid` to reparent to PID 1 while sharing the agent's OS UID.
- On a single-UID macOS host, UI focus contention or spoofed local approval prompts drawn by another process running as the same user (cryptographic signing remains confined to the hardware key).
- Plaintext secret files created by `latch inject` while they remain on disk at mode `0600` under the user's OS UID.
