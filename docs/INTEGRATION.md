# Wiring applications to auth-server

This guide is for the engineer connecting an application or service to an
Auth deployment. It covers both login modes, the two ways a service can
verify identity, a checklist for a brand-new service, and the smoke test to
run afterwards. Which concrete services sit behind a given Auth deployment,
and their migration status, belongs in that deployment's own runbook (for
example in the client bundle repository), not here.

## Two deployment generations

**Password mode** (new deployments) uses an application authorization-code
handoff. Register the exact callback with `auth app create`, redirect the
browser through `/authorize`, exchange the code at `/token` with HTTP Basic
client authentication and S256 PKCE, apply the application's own membership
rules, and mint an application-only host cookie. The Auth host cookie is
never shared with an application.

**Magic-link mode** (legacy) mints one Ed25519-signed cookie on a shared
parent domain (`AUTH_COOKIE_DOMAIN`), and every service on a subdomain
verifies that same cookie. There is no per-service login and no per-service
password.

The rest of this document is organised by mode.

## Password mode: the application contract

An application that signs people in through a password-mode Auth implements
five things. Every application built so far follows this shape, and a new one
should too.

1. **Registration.** On the Auth host:
   ```bash
   auth app create <client-id> https://app.example.com/auth/callback https://app.example.com/signed-out
   auth app set-backchannel <client-id> https://app.example.com/auth/backchannel-logout
   ```
   The client secret is displayed once; Auth stores only its hash. One client
   ID and secret per deployment; never share a secret between applications or
   between deployments.

2. **Login.** Redirect the browser to `/authorize` with `response_type=code`,
   your `client_id`, the exact registered `redirect_uri`, `scope=openid email`,
   a random `state`, a random `nonce`, and an S256 PKCE challenge. The
   authorization response carries `code`, `state` and `iss`. `prompt=none` is
   supported for silent sign-in: a browser with a live central session comes
   back with a code, one without comes back with `error=login_required`, an
   account that must first change its password (or otherwise needs to
   interact with Auth) gets `error=interaction_required`, and an account
   without access to your application gets `error=access_denied`.

   **Re-authentication before a sensitive action (step-up).** To make the
   person enter their password again (and their second factor, if they have
   one) before something destructive or financial, start a new authorize
   request with `prompt=login`, or with `max_age=<seconds>` to ask only when
   their sign-in at Auth is older than that (`max_age=0` is the same as
   `prompt=login`). Auth shows its login form even though the central
   session is live, then returns a code as usual. Then **check the
   `auth_time` claim** of the `id_token` you get back (Unix seconds, when the
   person signed in at Auth) before you perform the action: for
   `prompt=login`, that it is no older than the moment you started the
   request, less a few seconds for clock difference; for `max_age`, that
   `now - auth_time <= max_age`. This check is the control. `prompt` and
   `max_age` travel through the browser, where the person, or anything
   running in their browser, can remove them, so a code coming back does not
   by itself mean the form was shown; `auth_time` is signed. A helper for
   this takes the action to guard, starts the flow with `prompt=login` and a
   fresh `state`, `nonce` and PKCE verifier, remembers the start time with
   them, and on the callback verifies the `id_token` as in step 3 plus the
   `auth_time` bound and that `sub` is the person already signed in.
   `auth_time` does not move while a session is in use, so a person who
   signed in yesterday and has been active since is still "signed in
   yesterday". `prompt=none` may be combined with `max_age`: a sign-in older
   than the bound answers `error=login_required`. Any other `prompt` value
   (`consent`, `select_account`, a list of several) and a `max_age` that is
   not a plain non-negative whole number come back as
   `error=invalid_request`.

3. **Code exchange.** POST the code, `redirect_uri` and `code_verifier` to
   `/token` with `client_secret_basic` (a `client_id` form field is optional
   and, when present, must match the Basic username). The response carries the standard
   identity claims directly and as an EdDSA-signed `id_token`; verify it
   against `/jwks.json` (exact `iss` and `aud`, live `exp`, matching
   `nonce`). There is no `access_token`: Auth has no resource server. `amr`
   lists how the session was authenticated (`pwd`; plus `otp` for an
   authenticator code or `mfa` for a recovery code) and `acr` is
   `urn:elcanotek:loa:2` when a second factor was proven, `loa:1` otherwise;
   an application that wants to insist on a factor checks them, Auth itself
   already refuses to hand out a code for a session the account's policy
   deems insufficient.

4. **Local membership, then a local session.** Auth answers "who is this" and
   "may they sign in to this application". Keep a local allowlist or
   membership table keyed by Auth's `sub`, but let Auth maintain its enabled
   state through the signed desired-state event below. The application still
   owns enforcement, roles, and all application data. Show a clear "no
   access" page rather than a redirect loop for a signed-in person who is not
   enabled, then mint your own session following the conventions below.

5. **Sign-out, both directions.**
   - Your logout control revokes your session, clears your cookie, and sends
     the browser to Auth's `GET /logout?client_id=<your id>`. Auth revokes
     every central session of the account, fans a signed back-channel logout
     out to every application with a back-channel endpoint that the account
     has signed in to, and lands on its
     login page. Never
     end only your own session from a user-facing logout: a silent sign-in
     would put the person straight back in.
   - Expose `POST /auth/backchannel-logout`. It receives Auth's `logout+jwt`
     (EdDSA, `kid`, exact `iss` and `aud`, live `exp`, the back-channel event
     claim, no `nonce`), revokes every session for the subject, and records
     `jti` so retries are idempotent. Return a 2xx once the sessions are
     revoked. Auth's delivery worker retries every non-2xx response with
     backoff, 400 included, and undelivered events appear in
     `auth app show`. The back-channel event object is empty: the token
     carries no reason, so treat every event the same way and end the
     subject's sessions. `sub` is the identity key; the non-standard `email`
     claim is included only for correlation. Read Auth's
     `/jwks.json` at runtime (cache about ten minutes, refresh once when a
     token names an unknown `kid`, keep the cached set on a failed fetch) so a
     signing-key rotation is a one-sided change on Auth; a static
     `AUTH_SIGNING_PUBKEY` is the bootstrap and offline fallback.
   - The same endpoint receives exactly one form field: either the logout
     field above or `access_token`. An access token is an EdDSA JWT with
     `typ=access+jwt`, exact `iss`/`aud`, live `iat`/`exp`, `sub`, normalized
     `email`, `jti`, no `nonce`, and an
     `events["urn:elcanotek:event:application-access"]` object containing
     `action` (`grant` or `revoke`) and a positive integer `version`.
     Atomically remember the last version per issuer+subject and ignore the
     same or an older version. Grant enables or creates local membership;
     revoke disables it and ends its sessions without deleting roles or owned
     data. Return 204 only after the local state is durable; return 503 for a
     retryable failure. The event may include a string-to-string `settings`
     object whose keys and values are application-defined and strictly
     validated by that application.

### Display language

Auth serves English (`en`), Spanish (`es`), Portuguese (`pt`), German (`de`),
French (`fr`), Italian (`it`), Hindi (`hi`), Bengali (`bn`), Ukrainian (`uk`),
Simplified Chinese (`zh`), Japanese (`ja`), Korean (`ko`), Russian (`ru`),
Arabic (`ar`, RTL), Hebrew (`he`, RTL; legacy `iw` normalizes to `he`),
Polish (`pl`), Dutch (`nl`) and Turkish (`tr`).
Pass the application's current language as `ui_locales=es` on `/authorize`; space-separated
OIDC preferences and regional tags such as `es-MX` and `pt-BR` are accepted.
`?lang=pt` is the explicit override, followed by `ui_locales`, a saved choice,
`Accept-Language`, then English. The language selector offers native names and
also works without JavaScript.

Browser preference uses `localStorage["elcano.language"]`. Auth also keeps an
HttpOnly, SameSite=Lax, host-only `elcano_language` cookie so POST responses and
server-rendered navigation retain that choice. It always uses Secure, including on localhost;
it is never a parent-domain cookie and carries no identity or authorization.
Local storage takes precedence over an older cookie on GET pages. POST responses
with one-time passwords or recovery codes are never reloaded to change language.

Pass a supported language (such as `lang=en`, `lang=es`, `lang=pt`, `lang=de`,
`lang=fr`, `lang=it`, `lang=hi`, `lang=bn`, `lang=uk`, `lang=zh`, `lang=ja`,
`lang=ko`, `lang=ru`, `lang=ar`, `lang=he`, `lang=pl`, `lang=nl` or `lang=tr`)
when handing the browser to
`GET /logout?client_id=<your id>`. Auth retains the normalized preference in
its local `/?notice=signed_out&lang=…` landing, so the notice keeps its language
even when browser storage is unavailable. Auth's own sign-out forms do the same.
RP-initiated logout still lands on Auth; this does not select an application's
registered logout URI or accept a caller-supplied return URL.

Language changes leave `redirect_uri`, `state`, `nonce`, PKCE values, authorization
codes and callback parameters unchanged. Applications retain their own language
preference after the callback; Auth does not add language data to identity claims
or application redirect destinations. Existing callback and `return_to` validation still
applies. User names, email addresses, application names and branding copy remain
as configured; the interface translates only Auth-owned messages.

### One way: Auth to the application

Membership flows one way. Auth is the source of truth for who may use an
application and with which application settings (Fleet's roles and team),
and pushes that desired state with the provisioning events above. It does not
accept account changes back from an application: an application cannot
change identity data in Auth. Fleet, when it signs in through Auth, changes
no account, role or team itself (Fleet ADR-0095), so there is nothing to
report. An earlier version accepted signed account reports from Fleet at
`/apps/<client-id>/events` and mirrored them; that endpoint is gone (a 404),
and so are `auth app set-events-secret`, `clear-events-secret` and `compare`.

#### Team sync

Auth's teams are the source. Once team sync is on for the `fleet`
application (`auth app show fleet` prints `team sync: on|off`), each
account's Auth team is sent to Fleet; nothing comes back.

- A push to Fleet carries a third settings key, `team` (`""` = no team), next
  to `chat_role` and `ops_role`, and a fourth, `team_rename`: the version of
  the newest team rename queued for Fleet when the push was written (`"0"`
  before any), so Fleet can ignore a team that reaches it after a rename it
  has already applied. It rides only on pushes that carry the
  roles: an account granted Fleet without permissions (before they existed,
  or with a bare `auth user access <email> fleet on`) has none, and Fleet
  keeps its own team and role for it until `auth user fleet` or the console
  sets them. Any Auth-side team change (the
  account's row, a batch team change, `auth user team`) on an account granted
  Fleet queues a push. Fleet applies the team the way its own admin page did,
  which also un-shares the person's team content when the team really
  changes.
- A team is at most 64 bytes with no control characters, the same rule as a
  Fleet team label, everywhere in Auth.
- **One spelling per team.** A team typed in the console or with
  `auth user team` that matches an existing team ignoring case is saved with
  the spelling already in use, and a case-only edit of an account's own team
  is no change. Fleet keeps a team's spelling when told one that differs only
  in case, so without this Auth could show a spelling Fleet never adopts. The
  team import keeps Fleet's exact value.

**Renaming a team** (the console's Teams dialog, or `auth team rename
<from> <to>`) relabels every account on it and, with team sync on, sends the
rename as ONE application-wide message rather than a push per member: Fleet
would read each member's new team as a move, unshare what they shared with
the old team and leave its shared projects under the old name. The message is
an EdDSA-signed JWT with `typ: team+jwt`, posted as the single form field
`team_token` to the back-channel endpoint. It names no account (no `sub`, no
`email`) and carries `iss`, `aud` (the client id), `iat`, `exp`, `jti` and one
event, `urn:elcanotek:event:team-rename`, with exactly `from`, `to` and a
`version` that rises by one per rename for that application. A name that
matches another team ignoring case takes that team's spelling and merges the
two (the console says so before it happens). Auth sees only its own labels, so
it cannot know whether the application still files something under the new
name from an earlier team; Fleet treats a name it still has projects under as
a live team and joins it (a name nothing carries is retired first), and the
console's confirm says so. Auth keeps sharing intact by
ordering:

- renames for an application go out in version order, one at a time, each
  retried until the application answers 2xx;
- no per-person grant for that application goes out while one of its renames
  is undelivered, so the application never sees the new name before the
  rename (a revoke is never held, and carries no team: it changes none, and
  a rename that keeps failing must not keep anyone's access open);
- a per-person push still queued with the old name is rewritten to the new
  one (a new version and event id) in the rename's transaction, so the
  application never sees the old name after it; any other queued push naming
  a team gets the rename's version, since it goes after the rename and its
  team (a move made just before) is the newer one. A delivered one is rewritten
  too but not resent: a new or rotated back-channel endpoint replays every
  person's latest push, and a rebuilt application there has no rename history
  to ignore an old name by.

Ordering on Auth's side assumes one deliverer sending at a time (it does). A
push can still reach the application late if the application was slow to
answer and kept working after Auth gave up on it, so the application also
ignores the team in a push whose `team_rename` is older than the last rename
it applied (Fleet does). The receiving application applies each rename version
once (a redelivery after a lost acknowledgement is a no-op), treats a rename of
a team it does not have as done, and answers 204, 400 for a malformed one, or
a 5xx to be retried. Versions follow the clock (at least the current Unix
time, and above the last one). A rename that cannot be delivered holds that
application's pushes; `auth app show fleet` prints it with its last error. A
rename made while the application has no back-channel endpoint waits, with its
pushes, until one is set; a changed endpoint takes waiting renames with it.
Turning team sync off takes the team out of every push, including the
delivered ones a new endpoint would replay (no team is sent with sync off).
Renames are still recorded while it is off, and wait. Turning it back on sends
the waiting renames in order, ahead of the pushes, and gives those delivered
pushes each person's current team for such a replay; it sends nothing else by
itself. So a rename made while sync was off still reaches the application as a
rename, not as one move per person. A team import drops waiting renames and
takes the team out of queued pushes, since it makes the application's teams
Auth's; it refuses to run while a rename or an access push is being
delivered, which cannot be recalled. A new or rotated back-channel endpoint replays every person's push
with their team as Auth has it then (none with sync off), since a rebuilt
application there knows nothing of earlier renames or imports.

With team sync off, teams are not sent. For a Fleet with no teams yet,
switch it on by hand: `auth app team-sync fleet on` pushes nothing on its
own, and each person's next grant or change carries Auth's team. A Fleet that
already has teams needs a **one-time import** first, after its people are
granted Fleet in Auth (the import skips anyone without a grant), so the first
push cannot take people out of their Fleet teams:

```bash
fleet account-events export > fleet-accounts.jsonl         # on the Fleet host
auth app import-teams fleet - < fleet-accounts.jsonl        # dry run: the plan
auth app import-teams fleet - --apply < fleet-accounts.jsonl
```

For each Auth account the plan says `set` (granted Fleet and in the export:
takes Fleet's team), `clear` (absent from the export: there is no Fleet team,
so the Auth team is removed), `no-op`, `skipped` (in the export but not
granted Fleet, or no Auth account; nothing changes) or `invalid`. It also
records Fleet's roles for a granted account Auth holds none for, so its later
team changes can ride a push. `--apply` makes those changes in one
transaction without pushing anything (Fleet already has these teams), audits
each with source `import`, and switches team sync on. Check that the export
is complete before applying it, and run the two back to back. This is a
migration, not ongoing sync: from then on Auth is the source.

### Application session conventions

- Opaque 256-bit token, stored only as its SHA-256 hash; host-only cookie
  (`__Host-` prefix in production), `HttpOnly`, `SameSite=Lax`, `Path=/`.
- Idle limit 12 hours, absolute limit 24 hours, enforced server-side on every
  request; the idle clock never extends past the absolute limit. Application
  sessions are deliberately much shorter than the 30-day central session:
  expiry costs the person only a redirect, because the code handoff signs
  them back in silently while the central session is live, and the short
  limit bounds a stolen application cookie and forces a daily re-check that
  the account is still enabled.
- Touch interval one minute: only write `last_seen_at` when the previous
  touch is more than a minute old. Keep it a constant, not a setting.
- Revoking someone's local access ends that email's sessions in the same
  transaction.

## Magic-link mode: the two integration patterns

There are exactly two ways a downstream service can verify the shared
cookie.

**Pattern A: Caddy `forward_auth`.** The downstream Caddyfile sends every
request through `https://auth.example.com/verify` before it reaches the app.
Unauthenticated requests are bounced to the login page; authenticated ones
reach the app with `X-User-Email` and `X-User-Tenant` already set. The app
needs zero auth code, it just trusts the headers.

**Pattern B: verify the cookie natively in the app.** The app holds the
Ed25519 public key (`AUTH_SIGNING_PUBKEY`) and verifies the cookie's signature
and base64url payload directly (about 50 lines in Go, TypeScript or Python;
`internal/token/token.go` is the reference). It needs no per-request call to
`/verify`, but every Pattern-B service must be given the current public key
(`auth pubkey` on the Auth host prints it) and re-given it after a key
rotation. The public key can only verify, never sign, so distributing it
carries no forgery risk.

**Adding a membership gate.** Some services should admit only people they
know, not everyone with a valid cookie. Use Pattern B for those and, after the
cookie verifies, look the email up in the service's own users table: known
means in, unknown but validly signed in means a 403 "ask an administrator
for access", not a redirect loop back to Auth. The cookie answers "who is
this"; the local table answers "is this person allowed into this service".

### Pattern A: the Caddy snippet

Drop this into the service's existing Caddyfile, substituting your actual
hostnames and port:

```caddy
app.example.com {
    forward_auth auth.example.com {
        uri /verify
        copy_headers X-User-Email X-User-Tenant

        # forward_auth's default behaviour on 401 is to pass it through to
        # the browser, which sees a stark "Unauthorized" page. We want a
        # redirect to the login UI instead.
        @denied status 401
        handle_response @denied {
            redir https://auth.example.com/?return_to=https://{host}{uri} 302
        }
    }
    reverse_proxy 127.0.0.1:3000
}
```

`copy_headers` is the load-bearing line: it forwards the headers `/verify`
returns to the upstream. Without it the upstream gets a bare 200 or 401 and no
identity. Copy both headers.

After editing the Caddyfile:

```bash
sudo systemctl reload caddy
```

Then in the upstream app, read the headers:

| Language | How to read |
|----------|------------|
| Go (net/http) | `email := r.Header.Get("X-User-Email")` |
| Next.js (App Router) | `const email = (await headers()).get("x-user-email")` |
| Express | `const email = req.headers["x-user-email"]` |
| FastAPI | `email = request.headers.get("x-user-email")` |
| Flask | `email = request.headers.get("X-User-Email")` |

> Trust the header **only** when the app is on loopback and Caddy is the only
> entry point. If your app is publicly reachable on its own port, an attacker
> can forge the header.

### Pattern B: what to verify

The cookie value is `base64url(payload).base64url(signature)`. Verify the
Ed25519 signature over the base64url payload string with the public key,
decode the payload `{typ, sid, email, tenant, iat, exp}`, and then:

- **Check `typ`.** Magic links are signed with the same key in the same
  envelope (`"typ":"magic"`). Accept `"typ":"session"`; accept a payload with
  no `typ` only when it also has no `nonce` (a cookie minted before `typ`
  existed); reject everything else. Without this check a sign-in link, even a
  used or replaced one, works as a cookie until it expires.
- Reject when `exp` has passed, and treat `email` as the identity.

Logout is a link that POSTs to the Auth host's `/logout`; the service simply
starts seeing an absent cookie. Auth also records the signed-out cookie and
refuses it on `/verify` and `/me` until it expires, so a copy of it stops
working behind Pattern A. A Pattern-B service that verifies locally cannot
see that record; it should keep its own sessions short or check `/verify`
for sensitive actions.

## New service checklist (magic-link mode)

- [ ] **Pick a hostname** under the cookie-shared parent. Yes:
      `widgets.example.com`. No: `widgets.someotherdomain.com` (the cookie
      won't ride).
- [ ] **Run the service on loopback only.** No `0.0.0.0`. Caddy is the only
      thing that should ever talk to it. This is what makes the
      `X-User-Email` header trustworthy.
- [ ] **Drop the Caddy snippet** (Pattern A) into the service's Caddyfile, or
      verify natively (Pattern B) if you need a membership gate.
- [ ] **Read `X-User-Email` and `X-User-Tenant`** from every authenticated
      request. That's your identity model. Do not build your own login flow.
- [ ] **Carve out any unauthenticated endpoints** (webhooks, health probes,
      public docs) into a separate Caddy block without `forward_auth`.
- [ ] **Skip the users table** unless you need per-user state. Most services
      should key per-user data by the email from the header.
- [ ] **If you do need a users table**, treat it as an audit log or profile
      table, not an authentication store. No password column. Insert on first
      sight, update `last_seen` afterwards.
- [ ] **Logout link.** Render a control that POSTs to
      `https://auth.example.com/logout`.

For a new service in **password mode**, follow "the application contract"
above instead: register it, implement the code exchange, keep your own
membership decision, and wire both sign-out directions.

## Smoke-testing your integration

After wiring, run this check from a private browser window:

1. **Pre-auth fetch.** Visit `https://your-service.example.com`. You should be
   redirected to Auth (magic mode: `/?return_to=…`; password mode: your
   application's own redirect to `/authorize`, then Auth's login page).
2. **Sign in.** You should land back at `your-service.example.com`, not on the
   Auth host.
3. **Refresh.** The page should load without redirecting; the session is
   persistent.
4. **Logout.** Use the service's sign-out, then refresh. You should be back at
   the login form. In password mode, also confirm the other applications you
   were signed in to are signed out within seconds.

If step 1 succeeds but step 2 lands you on the Auth host, magic mode's
`return_to` was rejected by the allowlist (`AUTH_RETURN_TO_HOSTS`; by default
any subdomain of `AUTH_COOKIE_DOMAIN`, and `https` only while
`AUTH_COOKIE_SECURE` is on), or password mode's callback did not
exactly match the registered one.

If step 3 fails, the cookie isn't being saved: usually `AUTH_COOKIE_DOMAIN` is
wrong, or a `Secure` cookie is being set over plain HTTP.

**Home Screen web apps (magic mode).** On iPhone and iPad, a site added to the
Home Screen keeps its own cookies, separate from Safari's, and an emailed link
always opens Safari. Sign-in from such an app works through the six-digit code
in the same email, typed on Auth's "check your inbox" page inside the app. The
service needs no change for this, provided its unauthenticated redirect to
Auth is a normal top-level navigation (not a `fetch`) and it sends
`return_to`, so the person lands back in the service.

## Common foot-guns

- **The cookie domain must be a parent of every service host** (magic mode).
  `Domain=example.com` works for `auth.example.com` and `app.example.com`;
  `Domain=auth.example.com` only works for Auth itself.
- **`SameSite=Lax` breaks cross-site POST redirects.** A form that POSTs to
  its own domain is fine; one that POSTs to a different domain loses the
  cookie. Keep submission flows on the service that owns the form.
- **`Secure` cookies on plain HTTP.** With `AUTH_COOKIE_SECURE="true"` (the
  default) a downstream on `http://` never sees the cookie. Fix the downstream
  to HTTPS, or, for loopback development only, set both
  `AUTH_ALLOW_INSECURE_DEV="true"` and `AUTH_COOKIE_SECURE="false"`.
- **Stale `forward_auth` target.** Caddy resolves the Auth hostname once and
  may cache the address; after moving Auth to a new box, restart Caddy.
- **DNS from the downstream box.** `forward_auth` is server to server. If the
  downstream box should reach Auth over a LAN or loopback address instead of
  the public one, set `/etc/hosts` accordingly.
- **Password mode and the callback.** `/authorize` compares `redirect_uri`
  byte for byte with the registered value. A trailing slash or an `http`
  scheme in development is enough to get `invalid_request`.

## What auth-server does not do

- **Enforcement of roles or permissions inside an application.** Auth says "this is
  alice@example.com" and, in password mode, "alice may sign in to this
  application" (per-application access, granted in the admin console or with
  `auth user access`; `/authorize` refuses otherwise, with Auth's own "No
  access" page interactively and `error=access_denied` for `prompt=none`).
  Auth may transport application-specific settings chosen in its admin UI
  (currently Fleet Chat/Ops roles and team), one way, but the receiving
  application validates, stores, and enforces them. Auth's own administrator flag is separate and
  gates only its console at `/admin`.
- **Step-up beyond TOTP.** Magic links are themselves an inbox-possession
  factor. Password mode has authenticator-app (TOTP) two-factor sign-in,
  optional or required by policy, with recovery codes; passkeys and an
  upstream identity provider could sit behind the login step later.
- **Per-user blocking in magic mode.** The allowlist is domain-grain. To block
  one person without their whole domain you need a denylist or a per-service
  gate. Password mode has per-account `auth user disable`.
- **Token revocation in magic mode.** Those cookies are signed and
  self-contained. `/logout` records the cookie it receives, and `/verify` and
  `/me` refuse it from then on, but a Pattern-B service verifying locally
  still accepts it until it expires, and there is no "sign out everywhere" for
  one person; rotating `AUTH_SIGNING_KEY` and redistributing the public key is
  the global big red button. Password mode is different: central
  sessions are server-side rows, so `auth user disable`, `auth user
  set-password`, `auth user revoke-sessions` and every sign-out end them at
  once and fan out a signed back-channel logout to every application that
  registered a back-channel endpoint.
- **CAPTCHA on `/magic`.** `/magic` has per-client, per-email and global send
  caps (`AUTH_MAGIC_RATE_PER_IP`, `AUTH_MAGIC_RATE_PER_EMAIL`,
  `AUTH_MAGIC_GLOBAL_LIMIT`), so one client can neither flood one inbox nor
  spend the global budget, but many clients together still can. Password mode
  has persistent per-account and per-IP failure limits.

If any of those start mattering, file an issue or extend the service; the
surface stays small.
