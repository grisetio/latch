# latch-helpers

Small ecosystem helpers that speak `latch-protocol` to `latchd` over Unix sockets or stdio.

| Binary | Role |
| --- | --- |
| `git-credential-latch` | Standard `git-credential(1)` helper on `agent.sock`. |
| `docker-credential-latch` | Standard Docker and OCI credential helper on `agent.sock`. |
| `latch-browser-host` | Native Messaging host that bridges browser extensions (Deadbolt protocol v6) onto the full-duplex `browser.sock`. |
| `latch-approve-fido2` | FIDO2 hardware approver and key enrollment tool, run by `latchd`'s `local_fido2` approver. |

## Socket resolution

- A helper connects only to a real Unix socket owned by the current user.
- An explicit `--socket` flag always wins.
- Only the `personal` profile reads the ambient socket variables (`LATCH_AGENT_SOCKET`,
  `LATCH_BROWSER_SOCKET`) and `LATCH_CONFIG`. Named profiles never connect to an ambient personal
  socket. They read their own `latch.toml` `[daemon]` socket keys, then fall back to their
  runtime directory.
- Requests use bounded read and write timeouts. A waiting request extends the read timeout by
  its own wait time plus headroom.

## latch-approve-fido2

`approve` reads one `latch-approval-v1` request line on stdin, validates the canonical capability
payload, and signs the `latch-capability-v1` WebAuthn challenge with:

```text
fido2-assert -G -t up=true -t uv=true <device>
```

It adds `-v` only when `--pin` is given, for interactive PIN entry. It prints one `response` or
`cancel` line.

`enroll` registers an ES256 credential with `fido2-cred -M` and verifies the attestation and user
verification with `fido2-cred -V -v es256`. It writes a v1 `<keyId>.json` key file.

libfido2 1.14 quirks for `fido2-cred`:

- `-v` requests user verification in both modes.
- On `FIDO_ERR_PIN_REQUIRED`, `fido2-cred` prompts for the PIN on the controlling terminal unless
  `-q` is given. With `--pin`, the helper drops `-q` and lets the tool write its prompt to the
  terminal. Without `--pin`, it passes `-q` and captures stderr.
- `-t pin=true` is not used, because libfido2 1.14 does not accept `-t` on `fido2-cred`.
- Stdin stays piped, because it carries the four newline-terminated registration fields. The PIN
  prompt reads `/dev/tty`. Values that contain a newline are rejected, so they cannot corrupt
  that protocol.

`fido2-assert` and `fido2-cred` print CBOR-wrapped byte strings. The helper unwraps them and
passes raw authenticator data through unchanged.

## latch-browser-host

- Chromium on some platforms passes `--parent-window=<hwnd>`. The host ignores it.
- The host shares one `browser.sock` connection between request calls and push frames. It tears
  that connection down only when the socket has died. A timeout on one request must not disrupt
  concurrent calls or push events. After `latchd` restarts, the host reconnects and push mode
  resumes.
- Native Messaging frames carry a 4-byte length prefix. A clean EOF before the prefix ends the
  stdio loop.

## Browser manifests

- Chromium-family browsers (Chrome, Chromium, Brave, Edge) allow callers through
  `allowed_origins`: `chrome-extension://<id>/`, where `<id>` is 32 characters from `a` to `p`.
- Firefox allows callers through `allowed_extensions`: add-on IDs such as `addon@example.org` or a
  braced UUID.
- Each manifest holds only the IDs its browser can use. `--browser all` never writes a Firefox ID
  into a Chromium manifest, or the reverse.
- When `LATCH_ALLOWED_EXTENSION_ORIGINS` is unset, the browser's manifest allowlist is the only
  caller check.
