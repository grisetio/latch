# latch-ssh

An OpenSSH `ssh-agent` server for `SSH_AUTH_SOCK`. It signs with vault SSH keys that never leave
`latchd`. Supported algorithms are `rsa-sha2-256`, `rsa-sha2-512`, and the post-quantum hybrid
`ssh-mldsa44-ed25519`.

`latchd` implements the backend hook. The hook supplies permitted vault keys, authorizes each
signature through `CapTable`, and appends events to `AuditLedger`.

## Per-key policy

| Field | Meaning |
| --- | --- |
| `allow_login` | The key may sign SSH userauth login challenges. |
| `allow_sshsig` | The key may sign `SSHSIG` blobs, such as git commits and tags. |
| `require_session_bind` | Login signing needs a prior `session-bind@openssh.com` on the connection. |
| `allowed_host_key_blobs` | When non-empty, every bound host key must match one of these exact wire blobs. |
| `allow_forwarding` | When false, forwarded `session-bind` connections are rejected. |

## Signing invariants

- Session bind: the agent verifies the host key signature over `session_id` before it records a
  bind. A forged signature is rejected.
- No rebind: under OpenSSH `PROTOCOL.agent` section 4.8, once a connection is bound for
  authentication (`is_forwarding == false`), it is never rebound to another host or session.
- Forwarding hops: when `allow_forwarding` is false, signing is denied if any recorded bind has
  `is_forwarding == true` or if more than one hop exists. A forwarding bind followed by a
  non-forwarding bind is still denied.
- Host key allowlist: every recorded bind is checked against `allowed_host_key_blobs`, not just
  the last one.
- Strict USERAUTH parsing: login signing input must parse as an RFC 4252 section 7
  `SSH_MSG_USERAUTH_REQUEST`, or as OpenSSH `publickey-hostbound-v00@openssh.com`. Its embedded
  `session_id` and public key blob must match the bind and the key. Any other blob is refused, so
  the agent is never a general signing oracle.
- SSHSIG separation: login keys and `SSHSIG` keys are separate permissions. A key without
  `allow_sshsig` never signs an `SSHSIG` blob.
- Taint: a peer can become tainted by `latch run` while its connection is open or a packet is in
  flight. Taint is re-checked for every request.
