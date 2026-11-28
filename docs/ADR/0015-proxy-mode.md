# ADR-0015: Proxy mode: agents use an `allow` secret without holding it; short-lived GitHub App tokens

- Status: proposed (owner direction 2026-11-20, P7-07 and P7-08)
- Date: 2026-11-20
- Extends: ADR-0012 (the vault), ADR-0004 (process separation)

## Context

In consent mode an agent runs as the owner's uid. Whatever `rootnod run` injects lives in a process of that uid, so a
determined agent can read it (`/proc/<pid>/environ`, ptrace; ADR-0012, Limit), and a helper's value is one `| cat`
away. For tokens an agent only needs to call one API with, holding the value is not necessary at all: something else
can add it to the request. And GitHub tokens need not be long-lived: a GitHub App mints installation tokens that
expire after an hour and are limited to chosen repositories and permissions.

## Decision

### A separate proxy under its own user

`rootnod-proxy` (crate `crates/proxy`) is a separate unit (`deploy/systemd/rootnod-proxy.service`) under the system
user `rootnod-proxy`, never an agent's (an agent of the same uid could read its memory) and never root. The approver
refuses to start when `proxy_user` is root, the hub's user or one of `secret_users`. The unit has no capabilities,
`ProtectProc=invisible`, `ProtectHome=yes`, `MemoryDenyWriteExecute`, `LimitCORE=0`, the vault and credstore
inaccessible, and only `AF_UNIX AF_INET AF_INET6 AF_NETLINK`. It is not `PrivateUsers=`: in a user namespace every
other uid reads as `nobody` and the caller check would refuse everyone.

It is not part of the approver: the root process stays synchronous, without network access and without an HTTP or
TLS stack (ADR-0004; its unit allows `AF_UNIX` only). The proxy's HTTP stack is the hub's (hyper, reqwest with rustls
and aws-lc-rs, no OpenSSL; no new crate in the workspace).

### Routes, set only at root's terminal

A route is a record field `proxy` (ADR-0012 records): `upstream` (`https://<host>[:<port>][/<base path>]`, lower-case
host, no user info, query, fragment, percent sign, `.`/`..` segment or trailing `/`), `header` (not `Host`, `Cookie`,
`Content-*`, `Accept-Encoding` or a hop-by-hop header) and an optional `scheme` (`Bearer`, `token`). It is set with
`rootnod admin secret proxy <name> <url> [--header H] [--scheme S|--no-scheme]` (default `Authorization: Bearer`)
and removed with `... proxy <name> off`, through the admin socket only; neither the hub, the phone nor the proxy has a
verb for it. It is journaled as a policy change (`proxy <url> <header> <scheme>`, `proxy off`, via `terminal`).

A route is served only while the secret's policy is `allow` (P7-07: "for allow secrets"). A GitHub App key never gets
a route.

### The approver's proxy socket

`/run/rootnod/proxy.sock`, root:`rootnod-proxy` 0660, and every connection's `SO_PEERCRED` uid must be `proxy_user`
(anyone else gets no reply). One command per connection (`rootnod_approver::proxy`):

- `catalog`: `secret_users`, the routes of `allow` secrets, the GitHub App keys. Never a value.
- `value <name> <caller uid>`: only for a caller in `secret_users`, a secret with a valid route and policy `allow`,
  not an App key, not expired. Journaled like an allowed secret request (`requested` with rule `secret:allow+proxy`,
  `allowed`, `consumed`, fsynced before the value leaves): the requester is the proxy process, the shown command line
  `rootnod-proxy --for-uid=<caller> <upstream>`. Refusals are journaled compactly (`secret_refused`). At most 120
  fetches a minute in total.
- `jwt <key>` and `token <key> <expires_at> <hex>`: GitHub Apps, below.

The caller uid is the proxy's word (a label, checked against `secret_users` again here). The proxy itself takes it from
the kernel.

### What the proxy does with a request

1. **Who is calling.** On the Unix socket (`/run/rootnod-proxy/http.sock`, 0666) `SO_PEERCRED`. On loopback TCP
   (`listen_tcp`, off by default) the owner of the client's socket, from the kernel with `sock_diag` (an exact
   `SOCK_DIAG_BY_FAMILY` lookup of the four-tuple, checked to answer for that socket); a non-loopback peer or a socket
   the kernel no longer knows is refused. Like `SO_PEERCRED`, this is the uid that created the socket. The uid must be
   in `secret_users`, else 403 before the approver is asked. Only an `ESTABLISHED` client socket counts, and uid 0 is
   refused: the kernel reports 0 for sockets no process owns any more (`TIME_WAIT`, closed), and root never needs
   the proxy.
2. **Not a browser.** A web page in the owner's browser also runs as the owner's uid. Any request with `Origin` or a
   `Sec-Fetch-*` header is refused, and on TCP the `Host` must be the loopback address and port itself (no DNS
   rebinding). This is a heuristic: a non-browser program of an allowed uid can use the proxy, which is the point.
3. **The path.** `/<route>/<rest>`, the route being the secret's name with `/` written `+`. `rest` may not contain an
   empty segment (but a trailing `/`), `.`, `..`, a backslash or a percent-encoded dot, slash, backslash or NUL; the
   parsed URL must still have the route's scheme, host and port. `GET /` lists routes and upstreams.
4. **Headers.** Every client copy of the route's header (any case) is removed, as are `Host`, `Content-Length`,
   hop-by-hop headers and those `Connection` names; `Accept-Encoding: identity` is set (the response is scrubbed, so
   it must be plain). The proxy adds `<header>: [<scheme> ]<value>`, marked sensitive.
5. **Upstream.** https only, the system's roots (or `ca_file`), no proxy from the environment, **no redirect is ever
   followed**: a 3xx goes back to the client, which does not have the value to send anywhere.
6. **The response.** Status and headers (without hop-by-hop, `Content-Length` and `Content-Encoding`) and the body
   (at most `max_body`, 16 MiB), each with every occurrence of the value replaced by `[redacted:<name>]`, so an
   upstream that echoes the header (an error page, a debug endpoint) does not hand it over. A net like `rootnod run`'s
   scrubbing, not a boundary: an upstream that returns the value transformed is not caught. A response with any
   `Content-Encoding` but `identity` (asked for, yet sent compressed) is refused with 502: a compressed body could
   carry the value past the scrubber.
7. **Errors** are the proxy's own short texts: the route, the upstream's host and what failed (`cannot connect`,
   `timed out`), never the value, the URL's query or what the upstream said.

Values are cached in the proxy's memory per route and caller for `cache_secs` (default 30, at most 60) and wiped when
dropped, so a busy agent does not journal every call. The approver reads the policy again on every fetch. A cached
value is also bound to the approver's **vault generation**, a counter that moves after every change to a value,
policy, route or App binding (and starts at a random value, so a restarted approver never repeats one): before it
serves a cached value the proxy asks for the generation (`gen`, one cheap call per request) and, if it moved or cannot
be read, drops the whole cache and fetches again. So `rootnod admin secret leaked`, a policy change or a removed route
reaches the very next request, not `cache_secs` later. Every catalog refresh also drops values whose route is gone or
no longer `allow`, and a catalog listed under another generation is read again before the request is forwarded, so
a removed or re-pointed route reaches the next request too. The approver's `VALUE` reply names the route it released
the value for (`VALUE <hex>\t<upstream>\t<header>\t<scheme|->`, read in the same step as the policy); the proxy
refuses to send the value along any other route (a change between catalog and fetch), and refuses a reply without
it. (An older approver without `gen` gets no caching at all: fail closed.)

### GitHub App tokens (P7-08)

The App's private key is a vault record marked with `github_app` (`app_id`, `installation_id`, `token`: the record
the tokens go to, `api`, optional `repositories` and `permissions`):
`rootnod admin secret github-app <key> --token <name> --app-id N --installation N [--repo r]... [--permission p=read|write]... [--api URL]`.
Root's terminal only; journaled as a policy change. The key must already have policy `deny`, must parse as an RSA key
(PKCS#1 as GitHub hands it out, or PKCS#8) and may have no route or helper mark; the token record may not be a key.

- **The key never leaves the approver**, whatever its policy: `rootnod run`, `secret get`, helpers and the proxy are
  all refused for a record with `github_app`, in admission and again at release.
- The approver signs a JWT (RS256 with aws-lc-rs, the crypto the passkey code already uses: `iat` 60 s back,
  `exp` 120 s ahead, `iss` the App id) and hands it to the proxy with the binding (`jwt <key>`).
- The proxy exchanges it at once: `POST {api}/app/installations/{id}/access_tokens` with the owner's repositories and
  permissions, and hands the token back (`token <key> <expires_at> <hex>`; printable ASCII, at most 1 KiB, expiry
  within the next 65 minutes).
- The approver stores it as the token record (a new record gets policy `allow`: the owner chose this when binding the
  App; an existing one keeps its policy, helper mark and route) with a new field `expires_at`, journaled as
  `secret_stored` via `github-app`. A record past `expires_at` is never released ("expired; rootnod-proxy mints a new
  one").
- The proxy mints at start, then whenever the last token expires within 10 minutes (checked every `refresh_secs`).
- **Every JWT is journaled** before it is signed, as an allowed secret request for the key (rule `secret:jwt`, command
  line `rootnod-proxy --github-jwt app=<id> installation=<id>`): it shows in the key's log and in the leak report.
  Existing journal events only, so an older approver still reads the journal.
- **At most 3 JWTs per key in 10 minutes** (one in about 50 minutes is normal; the rest is room for a retry).
- **`rootnod admin secret leaked <key>` stops it**: no JWT is signed for a key reported leaked until a new key is
  stored (`secret set <key>`, after rotating it at GitHub). The state is derived from the journal (`deny (leaked)`,
  ended by `secret_stored` or `secret_deleted`), so it survives a restart without a new record field.

So the minted token is an ordinary `allow` secret: `rootnod run --secret GH_TOKEN=github/token -- gh ...`, the
git-credential helper once marked (`rootnod admin secret helper github/token on`), and a proxy route
(`rootnod admin secret proxy github/token https://api.github.com`).

Why the exchange runs in the proxy and not in the approver: the approver has no network (above). The cost is that the
proxy's user sees JWTs, which for two minutes each can mint tokens with all of the App's permissions on every
installation, not only the owner's subset. A compromised proxy therefore has the App's full power for as long as it
runs: **a compromised proxy user equals a compromised App** (within the rate limit, and until `leaked`). Create the App
with only the permissions the agents need and install it only on the repositories they need, one App per host; the
per-binding repositories and permissions are a second line. After a suspected compromise: `rootnod admin secret
leaked <key>`, revoke the private key in the App's settings and generate a new one, then `secret set <key>`.

### GitHub App setup (the owner, once)

1. GitHub → Settings → Developer settings → GitHub Apps → New GitHub App (for an organisation: the organisation's
   settings). Name it (e.g. `rootnod-<host>`), any homepage URL, **Webhook off**, "Only on this account".
2. Repository permissions: only what the agents need, e.g. Contents read and write, Pull requests read and write,
   Metadata read (always on). Nothing else.
3. Create it, note the **App ID**, then "Generate a private key" (a `.pem` downloads).
4. "Install App" → choose only the repositories agents may push to. The installation id is the number at the end of
   the installation's settings URL (`.../settings/installations/<id>`).
5. As root at the terminal:

   ```sh
   rootnod admin secret set github/app-key < ~/Downloads/<app>.private-key.pem
   rootnod admin secret policy github/app-key deny
   rootnod admin secret github-app github/app-key --token github/token --app-id <App ID> --installation <id> \
     --repo <repo> --permission contents=write --permission pull_requests=write
   shred -u ~/Downloads/<app>.private-key.pem
   ```

   Within `refresh_secs` the proxy mints `github/token`. Then, as needed, `secret helper github/token on` (git) and
   `secret proxy github/token https://api.github.com` (the API through the proxy). Pushes and API calls appear as
   made by the App (`<app>[bot]`), not by the owner.

### Rollback

No new journal event: routes and Apps are journaled as `secret_policy` labels, fetches as `requested`/`allowed`/
`consumed`, tokens as `secret_stored`; an older approver reads that journal. The records carry three new fields,
`proxy`, `github_app` and `expires_at`, left out when unset (a vault without them reads as before). An older approver
refuses a record that carries one (`deny_unknown_fields`, closed). Before rolling back to an approver without the
proxy: `rootnod admin secret proxy <name> off` for every route, `rootnod admin secret github-app <key> off` for every
App, and `rootnod admin secret rm <token record>` (or `secret set` it by hand, which drops `expires_at`).

## Consequences

- An agent can use a routed secret for everything the upstream lets that token do; it cannot read it. Use is still
  journaled per fetch (not per request: the cache).
- The proxy's user sees every routed value it fetched, as the hub sees a value it relays (ADR-0012, H-7). It is a
  second unprivileged service an attacker may target; it holds no state on disk.
- Every uid in `secret_users` can use every route. Per-route users are not modelled.
- With `listen_tcp` every local uid can connect; only the uid check stands between them and the routes.

## Alternatives considered

- **The proxy inside the approver:** no extra user or unit, but a network-facing HTTP and TLS stack in the root
  process. Rejected (ADR-0004).
- **The proxy as the agent's user:** trivial to deploy, but the agent could read the values out of its memory.
- **Minting in the approver with its own TLS client:** keeps JWTs in root, but puts network access into root for one
  feature; the proxy would still see every token it forwards.
- **Minting on demand when an agent asks:** the approver would have to call out to the proxy and wait. The proxy
  refreshes ahead of expiry instead, and the approver only stores what it is handed.
- **Per-host pinning of IP addresses or certificates:** the TLS name check against the route's host already ties the
  value to that host; pinning would break with every certificate rotation upstream.
