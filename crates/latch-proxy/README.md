# latch-proxy

The HTTP data plane of `latchd`. It runs two listeners on `hyper` 1 and `tokio-rustls`:

- a reverse proxy, which clients reach through a `*_BASE_URL` plus a placeholder credential;
- a forward HTTPS proxy, which clients reach through `HTTPS_PROXY`. It terminates TLS with a
  per-session CA.

`latchd` implements the authorizer and audit hook on top of `CapTable` and `AuditLedger`.

## Modules

| Path | Role |
| --- | --- |
| `server.rs` | Listeners, request pipeline, and response guards. |
| `server/placeholder.rs` | Finds the credential in its slot before a route is chosen. |
| `server/routing.rs` | Selects a run route, a reverse route, or a forward route. |
| `run.rs` | Run-scoped proxy credentials for `latch run`. |
| `redactor.rs` | Secret registry, outbound leak scanner, and streaming response redactor. |
| `ssrf.rs` | Dial-time IP checks. |
| `ca.rs` | Per-session CA and upstream `rustls` client config. |
| `signers/` | AWS SigV4, OCI HTTP Signatures, GitHub App, Tailscale, OAuth2, and OAuth capture. |

## Request pipeline

Every injected request passes these steps in this order. Changing the order breaks a guarantee.

1. Scan the outbound request for known real secret values, before authorization or injection.
   The URI and query are never an allowed slot. A secret may appear only in its bound header
   slot for its bound host. Unknown reverse routes and unconfigured forward hosts are scanned
   too.
2. Run the canonical HTTP policy matcher: smuggling, path traversal, method override, and the
   token-minting denylist.
3. Authorize the capability and spend the lease.
4. Take the upstream dial target only from the declarative policy, or from the AWS scope. Never
   take it from the client `Host`.
5. Consume the checked placeholder. Signers replace synthetic credentials themselves. The AWS
   scope is kept until the signer has parsed it.
6. Force `Accept-Encoding: identity`, so a compressed body can never bypass redaction.

## Response guards

Applied to every response, in this order:

1. Reject `206 Partial Content`, which could slice a secret into ranges.
2. Check every `Content-Encoding` header and every token in it. Only an absent value or
   `identity` passes.
3. Never follow a 3xx redirect. Return 502 when the route requires it, otherwise strip
   sensitive headers.
4. OAuth capture: on a capture route, replace `access_token` and `refresh_token` with stable
   placeholders. With the global guard on, an unmatched response that carries a token-like field
   fails closed with 502.
5. Stream through the redactor.

Guard failures in steps 1 to 3 return 502. Run credentials get the same response protection as
catalog credentials, but they are not kept in the global registry after revocation. The vault
can lock while a request is in flight, so the guards re-read the registry.

## Listener rules

- The reverse proxy rejects any request with an `Origin` header (browser CSRF) and any
  non-loopback `Host` (DNS rebinding) with 403. The forward proxy rejects `Origin`.
- Only the forward proxy honors `Proxy-Authorization`. Only the reverse proxy may read a lease
  token from the route's own credential header. Injection then overwrites that header, so the
  lease token never reaches upstream.
- Body field injection substitutes the placeholder only inside the named JSON or
  `application/x-www-form-urlencoded` field. A placeholder anywhere else is rejected.
  `Content-Length` is recomputed to the new byte length.
- Request bodies are buffered for the leak scan. The default bound is 16 MiB per route. The
  configurable ceiling is 512 MiB. SigV4 bodies are capped at 16 MiB.

## CONNECT, SSRF, and SNI

- CONNECT authorizes only the transport. Each inner request must select its own route and spend
  its own lease. Reusing a run ID cannot revive a closed tunnel.
- In strict mode, CONNECT is allowed only to configured forward hosts and allowlisted tunnel
  hosts.
- The SSRF check runs at dial time, before a CONNECT is approved. `latch-proxy` resolves the
  host, checks every resolved IP, and dials the first validated address directly. This closes
  the DNS rebinding window.
- Always blocked: loopback, link-local, cloud metadata, `0.0.0.0/8`, reserved ranges, and IPv4
  addresses embedded in IPv6 (mapped, compatible, NAT64, and 6to4).
- RFC 1918, CGNAT, and ULA ranges are blocked unless that one route sets `allow_private_ip`.
  Loopback is allowed only by an explicit test option. Even then, metadata stays blocked.
- The TLS SNI must equal the CONNECT host exactly. An IP literal is accepted only when the CONNECT
  host is that IP.
- An absolute request URI and the `Host` header are checked independently, so one cannot
  contradict the other.

## Run credentials

- The registry owns run grants. Idle tunnels hold only weak references to the grant accepted at
  CONNECT. Dropping a registration closes every tunnel for that run.
- Basic username `latch` is reserved for runs. An invalid run credential never falls through to
  ordinary lease authorization or to an unguarded tunnel.
- A run credential is never a lease on a global route.
- Credential lookup never indexes a table by a secret and never short-circuits on a secret. It
  compares SHA-256 digests. Ambiguous credentials fail closed.
- The placeholder scanner checks every candidate and every byte, even after a match. Its
  Shift-And table is built in byte order, so only public input indexes it. Injection reuses the
  validated byte range and never searches for the credential again.
- A placeholder that is absent from its slot is distinct from one in the wrong slot, so routes
  can share an upstream. A marker on a route narrows the route set. An invalid target on a
  marked route never falls through to an unmarked route.

## OAuth2 refresh

- Refreshes are serialized behind one lock per token set. A rotated, single-use refresh token is
  never spent twice.
- The persist callback runs under that lock before the new token is used. A failed write is
  retried on the next request, so the callback must be idempotent.
- Tokens refresh 30 seconds before expiry. The credential form is never replayed to a redirect
  target.
- Errors returned to proxy clients never include upstream response bodies, URLs, or vault
  diagnostics.

## Redactor

- The registry holds each secret with its encoded forms: raw, URL-encoded (upper and lower hex),
  standard base64 with and without padding, base64url, and the JSON-escaped body.
- Needles are matched longest first, so overlapping raw and encoded forms are masked completely.
- Each match becomes an equal-length run of `*`. The streaming redactor holds back
  `max_needle_len - 1` bytes between chunks, so a secret split across chunks never leaks.
- Runtime-minted and captured secrets survive rebuilds of static bindings. They are cleared only
  on vault lock.

## Signers

Signers sign and forward the request themselves. They never return a raw signature to an agent.

- AWS SigV4: the agent sends a dummy SigV4 header. The signer derives the upstream
  `*.amazonaws.com` host only from the credential scope, pins the service, region, and host to
  policy, strips the dummy headers, and re-signs.
- OCI: strips dummy `authorization`, `date`, and `x-content-sha256` headers and signs with
  RSA-SHA256.
- GitHub App: signs an RS256 JWT (`iat = now - 60`, `exp = now + 600`) and caches the one-hour
  installation token.
- Tailscale: OAuth `client_credentials` exchange with short-lived caching.
