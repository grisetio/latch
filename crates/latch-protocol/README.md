# latch-protocol

Wire types, the capability model, and hardware approval verification for the Latch agent
authentication standard. The normative specification is `docs/STANDARD.md` in the
[Latch repository](https://github.com/grisetio/latch). This crate implements its v1 wire
schemas.

## Modules

| Module | Contents |
| --- | --- |
| `rpc` | `agent.sock` and `admin.sock` NDJSON envelopes, requests, responses, `DecisionCode`, and `format_latch_error`. |
| `capability` | `CapId`, `CapVerb`, `AuthScheme`, `ApprovalTier`, catalog entries, and lease summaries. |
| `approval` | Canonical approval payloads, signature verification, enrolled key files, and `latch-approval-v1` transport lines. |
| `browser` | `latch-browser-v1` messages on `browser.sock`. |
| `generate` | Value-free specs for blind login, secret, and alias generation. |
| `vault_exec` | `vault-exec-v1` lines for `exec` vault helpers. |
| `b64` | Strict base64url without padding (RFC 4648 section 5). |

## Framing

- Every socket speaks NDJSON: one compact JSON object per line.
- `PROTOCOL_VERSION` is `1`.
- A line holds at most `MAX_NDJSON_LINE_BYTES` (65536) bytes. Responses that need more use an
  explicit ceiling, up to `MAX_RPC_RESPONSE_BYTES` (16 MiB).
- Decoding rejects oversized lines and embedded newlines.
- `AgentEnvelope` flattens its request. Generation specs therefore reject unknown fields, so a
  misspelled option fails instead of being dropped.
- Optional delivery fields are omitted when unset, so older encodings stay byte-identical.
- No response, summary, or catalog type carries a secret value. Secret values cross only
  `browser.sock` fill and capture messages and the zeroized `exec_env` of a run.

## Capabilities

- `CapId` is a hierarchical name such as `cloudflare.dns.write`.
- `CapVerb` values do not imply each other. Holding one verb never grants another. Only the
  canonical snake_case names parse.
- `AuthScheme` says how an `http` capability authenticates upstream. Built-in schemes have fixed
  names. Any other well-formed name parses as `Custom`, so a new signer never changes `CapVerb`
  or breaks the wire. A `Custom` name must not shadow a built-in name.

## Approval signatures

- The signed message is the context prefix `latch-capability-v1` plus a NUL byte, followed by the
  canonical payload. `verify_with_context` accepts other contexts. Latch itself signs only the
  capability context.
- The canonical payload has `kind: "capability"`. It is compact UTF-8 JSON whose key order is the
  struct field order, at most 16384 bytes. Decoding requires the exact canonical bytes.
- A key ID is `base64url_nopad(SHA-256(SPKI_DER)[0..16])`, 22 characters.
- A comparison code is Crockford base32 of the first 50 bits of `SHA-256(SPKI_DER)`, formatted
  `XXXXX-XXXXX`.
- Verification reports the first failure in this fixed order: `unsupported_alg`, `unknown_key`,
  `expired`, `bad_signature`.
- Supported algorithms are `es256-der` and `webauthn-es256`.
- `webauthn-es256` requires user presence and user verification, the exact origin, the
  `rpIdHash`, and the challenge. It rejects backup-eligible credentials unless
  `allow_synced_passkeys` is true. The default is false.
- A WebAuthn origin must use `https` (or be `http://localhost`). Its host must equal `rp_id` or
  be a subdomain of it, and it must not carry a redundant default port.
- An enrolled key file is named `<keyId>.json`. Parsing checks the filename, the key ID, the
  algorithm, and the P-256 SPKI DER. `load_keys_dir` skips invalid files and sorts by key ID.

`latch-approval-v1` lines between `latchd` and an approver:

```text
latchd   -> approver  {"type":"request","payload":"<b64url canonical payload>"}
approver -> latchd    reply line; unknown fields are ignored
latchd   -> approver  {"type":"result","outcome":"approved"}
```

Approvers reject any line whose `type` is not `request`. `latchd` rejects replies with an unknown
type or a missing decision. `outcome` is one of `approved`, `denied`, `expired`, `bad_signature`,
`too_large`, or `invalid_encoding`.

## Browser messages

- Pull mode: a client sends one `BrowserRequest` per line and reads one response.
- Push mode: a registered browser host sends `host.hello` once, then receives
  `BrowserServerMessage` frames.
- Request `op` names are dotted. The retired undotted names (`list_for_origin`, `resolve_fill`,
  `read_domain_cookies`, `capture_check`, `capture_secret`) are rejected.
- Responses with a boolean `ok` field decode through `deserialize_ok_response`, which reads `ok`
  first. A frame with a missing or non-boolean `ok` is rejected. An `ok: false` frame never
  yields a success value, even when it also carries success fields.
- For `passkey.sign`, `latchd` checks the origin and `rp_id`, builds `clientDataJSON`, and signs.
  The passkey private key never crosses `browser.sock`.

## vault-exec-v1

The helper reads one JSON request line on stdin and writes one JSON object on stdout:

```text
{"v":1,"op":"resolve","item":"<id or title>","field":"password|username|totp|field:<name>"}
  -> {"value":"...","item_id":"...","name":"...","value_kind":"secret|totp_seed|totp_code"}
{"v":1,"op":"list"}
  -> {"items":[{"id":"...","name":"...","kind":"login|secure_note|secret","fields":[...],"uris":[...]}]}
any failure
  -> {"error":{"code":"not_found|locked|forbidden|ambiguous|...","message":"..."}}
```

A list item without `kind` is a `secret`. Response fields are optional on the wire. The caller
checks which fields the request `op` requires.

## Other conventions

- `InjectTarget` is `"-"` for stdout or an absolute file path. The path `/dev/stdout` decodes as
  stdout and re-encodes as `"-"`.
- `DEFAULT_SESSION_ENV_VARS` (`SESSION_ID`) is the default for `LATCH_SESSION_ENV_VARS`, the
  comma-separated list of variables that carry an agent session ID.

## License

MIT
