# latch-vault

The vault provider plane: a neutral item model, `latch://` and `deadbolt://` secret references,
and a closed set of providers dispatched by enum.

| Provider | Kind | Storage |
| --- | --- | --- |
| `local` | Mirrored | Latch's own XAES-256-GCM SQLite store. |
| `bitwarden` | Mirrored | Bitwarden or Vaultwarden items mirrored into that store. |
| `deadbolt` | Live | Queried from a local Deadbolt daemon on demand. |
| `exec` | Live | Queried from an administrator-configured helper program on demand. |

Live providers never write a value to Latch's disk.

## Item model

- Secret values live in `SecretString`, which is zeroized on drop and redacted in `Debug`. Every
  type that holds one is `ZeroizeOnDrop` and prints only value-free facts.
- Errors never carry a secret value. Messages name vaults, items, fields, and codes only.
- Bitwarden concepts (organizations, collections, folders, cipher types, URI match types, custom
  field types) stay inside the `bitwarden` provider. Neutral items carry them only as opaque
  `provider_meta` bytes.

## References

```text
latch://[<vault>/]<item>/<field>
deadbolt://[<vault>/]<item>/<field>
```

- Each segment is percent-decoded the way Deadbolt does it (`%2F` is `/`, `%25` is `%`). It must
  be non-empty and free of control characters.
- Fields are `username`, `password`, `totp`, or `field:<name>`. `deadbolt://` also accepts a bare
  custom field name, and `otp` for the one-time code.
- Reserved `latch.*` metadata fields are never addressable.

## Mirrored rows

- A row's payload format follows from its authenticated metadata, never from trial parsing. A row
  whose `provider_meta_bytes` equal the local marker holds a neutral payload. A row with
  Bitwarden cipher metadata, including every legacy v1 row, holds a Bitwarden `VaultItem`.
- New `local` items are v2 rows. Legacy rows in the same store vault are read through the same
  API, so stores written by older Latch versions keep working when the provider's store vault is
  `default`.

## Live providers

`deadbolt` speaks Deadbolt control protocol v48, one JSON line per connection:

```text
{"v":48,"cmd":"resolve","refs":[...],"purpose":...}
  -> {"type":"ok","reply":{"reply":"secrets","secrets":[{vault,item,title,field,value,file}]}}
  -> {"type":"error","code":...,"message":...}
{"v":48,"cmd":"status"}
```

- Deadbolt resolves titles and short IDs itself, and returns the current code for one-time
  password fields.
- Before connecting, the socket must be a real socket owned by this user. After connecting, the
  peer must run as this user.

`exec` runs the helper directly, with no shell, fixed arguments, and a minimal environment. The
wire format is `vault-exec-v1` from `latch-protocol`.

- `value_kind` defaults to `totp_seed` for `totp` and `secret` otherwise. Latch turns a TOTP seed
  into the current code, so a seed never leaves the provider.
- Before every run, the program must be an absolute path to a regular executable file owned by
  root or this user, and not group-writable or world-writable. Every directory on the path, and
  every symlink target, must meet the same rules. Sticky directories such as `/nix/store` are
  the exception.

Both live providers cap lines or output at 64 KiB and the whole exchange at 10 seconds, and
zeroize every buffer that held a reply.
