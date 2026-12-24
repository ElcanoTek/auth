# auth

[![CI](https://github.com/ElcanoTek/auth/actions/workflows/ci.yml/badge.svg)](https://github.com/ElcanoTek/auth/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**A small, self-hosted identity service: one Go binary, one SQLite file, and
no external identity provider.**

Auth gives a group of applications one place for sign-in, account access,
two-factor policy, and global sign-out. Applications receive short-lived,
Ed25519-signed identity assertions and keep their own host-only sessions,
roles, and data.

## See it in action

These are real captures from the embedded server-rendered UI. No frontend
build or external asset host is involved. The interface is available in English,
Spanish and Portuguese; the Language selector keeps your choice on this browser.

**Administrator portal — accounts, application grants, teams, and 2FA state**

![Auth administrator portal showing generic example accounts](docs/screenshots/admin.png)

**Application launcher — one sign-in, only the apps this account can use**

![Auth signed-in application launcher](docs/screenshots/account.png)

**Password sign-in — brandable, responsive, and dark/light aware**

![Auth password sign-in page](docs/screenshots/login.png)

## What it supports

It runs in one of two modes, chosen per deployment:

- **Password mode** (new deployments). Administrators create accounts; people
  sign in with email and password. Applications integrate through an
  OpenID Connect style authorization-code handoff (`/authorize`, `/token`,
  discovery, JWKS) and, if they register a back-channel endpoint, receive a
  signed, versioned desired membership whenever an administrator grants or
  revokes access, plus a signed logout when a sign-out, password change or
  disablement revokes the person's sessions. Two-factor sign-in with an
  authenticator app (TOTP) or, when outbound email is configured, a
  six-digit email verification code can be turned on by each person or
  required by policy. No administrator can reset their own password or
  two-factor sign-in; another administrator (or the operator CLI) does it,
  so a mailbox alone does not open an administrator account unless another
  administrator has reset its password. A web admin console at
  `/admin` manages accounts, per-application access, two-factor policy and
  sign-outs. See
  [`docs/AUTH_V2_IMPLEMENTATION.md`](docs/AUTH_V2_IMPLEMENTATION.md) for the
  design.
- **Magic-link mode** (legacy). People type an email address and click a
  one-time link, or type the six-digit code that comes with it (needed on an
  iPhone Home Screen app, where links open in Safari instead). The result is
  one Ed25519-signed cookie on a shared parent
  domain, which every subdomain either verifies natively or has Caddy verify
  for it with `forward_auth`.

Password mode is the recommended choice for new deployments. Magic-link mode
remains for stacks that intentionally share a parent-domain cookie.

## Contents

- [See it in action](#see-it-in-action) · [What it supports](#what-it-supports) · [Architecture](#architecture)
- [Quickstart](#quickstart) · [Environment](#environment) · [Tests](#tests) · [Tools](#tools)
- [Deploying to production](#deploying-to-production) · [Token format](#token-format) · [Layout](#layout)
- [Login UI](#login-ui) · [Why not a hosted provider?](#why-not-a-hosted-provider)
- [Security](#security) · [Contributing](#contributing) · [License](#license)

## Architecture

```
              browser
                ▼
   ┌─────────────────────────┐
   │  auth.example.com       │  TLS terminated by Caddy
   │  ───────────────────    │
   │  Caddy → :9000          │
   │     auth-server (Go)    │
   │     SQLite              │
   │     SendGrid / SMTP     │  (magic links; optional notices)
   └────────────┬────────────┘
                │
     password mode: /authorize → code → /token → application session
     magic mode:    Set-Cookie <cookie> Domain=example.com
                ▼
   ┌─────────────────────────┐    ┌─────────────────────────┐
   │  app-a.example.com      │    │  app-b.example.com      │
   │  own host-only session  │    │  Caddy forward_auth     │
   │  after the code handoff │    │  → /verify → headers    │
   └─────────────────────────┘    └─────────────────────────┘
```

**Password mode.** An application redirects the browser to `/authorize` with
its registered client ID, exact callback, `state`, `nonce` and an S256 PKCE
challenge. Auth signs the person in (or reuses the live central session),
checks that the account has been granted that application, and returns a
60-second single-use code. The application exchanges it at `/token` with
client authentication and receives standard identity claims plus an
EdDSA-signed `id_token`, then mints its own host-only session. The Auth
cookie is host-only and never shared with an application. Password
replacement, account disablement and sign-out revoke the central session and
queue one signed back-channel logout per application that registered a
back-channel endpoint, delivered by a retrying worker. Passive expiry sends
nothing.

Application grants use a separate latest-desired-state outbox. Auth retries
them until acknowledged, with a monotonic version per account/application, so
an application that was offline converges when it returns and an old delivery
cannot undo a newer administrator choice. Applications still enforce their own
roles and retain their own data; Auth can carry validated app-specific settings
such as Fleet's Chat and Ops roles.

**Magic-link mode.** Auth emails a one-time link signed with its Ed25519 key.
Clicking it sets a signed cookie on `AUTH_COOKIE_DOMAIN`, so it rides to every
subdomain. The same email carries a six-digit code that signs in the browser
that asked for it, typed on the "check your inbox" page: a link always opens
the device's default browser, which on iOS is never a Home Screen web app
(those keep their own cookies), and is not the laptop when the email is read
on a phone. Link and code are one credential; whichever is used first wins. Downstream services either verify the cookie themselves with the
public key, or let Caddy call `/verify` and pass `X-User-Email` and
`X-User-Tenant` headers to the upstream. Tenant is the email domain; the
allowlist of domains that may request a link is managed with `auth domain`.

Which services sit behind an Auth deployment, and how each one verifies, is
documented per deployment, not here.
[`docs/INTEGRATION.md`](docs/INTEGRATION.md) has the generic patterns and
checklists.

## Quickstart

Prerequisite: Go 1.27.5 or a compatible newer toolchain.

```bash
# Build both binaries.
make build

# Create a local-only configuration, then generate a signing key.
cp .env.local.example .env.local
./bin/auth-admin keygen
$EDITOR .env.local

# For a plain-HTTP password-mode development server, set:
# AUTH_SIGNING_KEY=<the private seed printed above>
# AUTH_ADDR=127.0.0.1:9000
# AUTH_HOSTNAME=localhost:9000
# AUTH_DATA_DIR=.localdata
# AUTH_LOGIN_MODE=password
# AUTH_ALLOW_INSECURE_DEV=true
# AUTH_COOKIE_DOMAIN=
# AUTH_COOKIE_SECURE=false
# AUTH_PASSWORD_COOKIE_NAME=auth_session
# AUTH_EMAIL_DRIVER=stdout

# Create the first account. The password is read without echo and is not
# placed in shell history.
mkdir -p .localdata
AUTH_DATA_DIR=.localdata ./bin/auth-admin user create alice@example.com
AUTH_DATA_DIR=.localdata ./bin/auth-admin user admin alice@example.com on

# Start the server, then open http://localhost:9000.
make run
```

The runtime default email driver is `stdout`, so a local magic-link flow can
work without an email provider when `AUTH_LOGIN_MODE=magic`,
`AUTH_ALLOW_INSECURE_DEV=true`, and `AUTH_COOKIE_SECURE=false`: each one-time
link prints to the terminal. This override is accepted only on a loopback
hostname and issuer.
The reference `.env.local.example` selects SendGrid to make its production
requirements visible; change it to `stdout` for local development.

### Password mode and application handoff

Set `AUTH_LOGIN_MODE=password` to use administrator-provisioned email and
password accounts instead of magic links. This is also the default when the
setting is omitted. For plain-HTTP local development, also set
`AUTH_ALLOW_INSECURE_DEV=true`, `AUTH_COOKIE_SECURE=false`, and
`AUTH_PASSWORD_COOKIE_NAME=auth_session`; production keeps the secure
`__Host-auth_session` default. Create more accounts
without placing their passwords in shell history:

```bash
make build
mkdir -p .localdata
AUTH_DATA_DIR=.localdata ./bin/auth-admin user create alice@example.com
```

The CLI prompts for a 12 to 128 character password and requires the person to
replace it after the first login. Register each application with its exact
callback and optional logout URL; the generated secret is displayed once and
only its SHA-256 hash is stored:

```bash
AUTH_DATA_DIR=.localdata ./bin/auth-admin app create explorer \
  https://explorer.example.com/auth/callback \
  https://explorer.example.com/signed-out
AUTH_DATA_DIR=.localdata ./bin/auth-admin app set-backchannel explorer \
  https://explorer.example.com/auth/backchannel-logout
```

Discovery lives at `/.well-known/openid-configuration` and the current plus
overlapping rotation keys are published at `/jwks.json`. An account may only
sign in to applications it has been granted (`auth user access`, or the
console). Consumers use each back-channel token's `jti` for idempotency.

## Environment

See `.env.local.example` for the full catalog. Minimum to start:

- `AUTH_SIGNING_KEY`: base64 Ed25519 private seed. Generate a keypair with
  `make build && ./bin/auth-admin keygen`; this is the private half.

For anything beyond localhost, also set:

- `AUTH_HOSTNAME`: the public hostname.
- `AUTH_LOGIN_MODE`: `password` or `magic`.
- In magic mode, `AUTH_COOKIE_DOMAIN` (parent of every subdomain that should
  see the cookie), `AUTH_ALLOWED_DOMAINS` (comma-separated email-domain
  allowlist; empty means open enrollment, never in production), and
  `AUTH_EMAIL_DRIVER` plus `SENDGRID_API_KEY` or the `AUTH_SMTP_*` settings
  with `AUTH_EMAIL_FROM`.
- In password mode, email is how the admin console adds people and resets
  passwords. With `ses`, `sendgrid` or `smtp` configured, Add user and Reset
  password email a one-time link to choose a password, and Auth sends
  best-effort security notices about two-factor and recovery-code changes.
  The console never shows or takes a temporary password, so no
  administrator ever holds someone else's password; temporary passwords are
  the operator CLI's alone (`auth user create`, `auth user set-password`).
  With `stdout` or no driver the console cannot add accounts or reset
  passwords (it says to use the CLI) and the audit log is the record; the
  one exception is a loopback development server with
  `AUTH_ALLOW_INSECURE_DEV=true`, where links are printed to the log.
- Never set `AUTH_ALLOW_INSECURE_DEV=true` outside loopback development. The
  server rejects it with a public hostname or issuer.
- Optionally `AUTH_CLIENT_CONFIG_DIR`: a checkout of a client bundle whose
  `branding:` block supplies the wordmark, logo, colours and login copy. Unset
  means the default look.

Optional abuse caps on `/magic` (sensible defaults apply if unset):

- `AUTH_MAGIC_RATE_PER_IP`: requests per client address per 15 min (default `30`).
- `AUTH_MAGIC_RATE_PER_EMAIL`: links per email per 15 min (default `10`).
- `AUTH_MAGIC_GLOBAL_LIMIT`: links across all emails per 60 min (default `500`).
  Set any of them to `0` to disable. See [docs/DEPLOY.md](docs/DEPLOY.md) for
  details.

## Tests

```bash
# Full gate: lint + vet + build + test
make check

# Go tests plus the operator CLI, doctor and key-only SSH shell tests
make test

# Boot real binaries and drive the sign-in and application handoff flows
make smoke

# Just one package
go test ./internal/store -v

# Coverage
go test -cover ./...
```

Tests worth highlighting:

- `TestMagicLinkConcurrentConsumeOnlyOneWins` (`internal/store`) fires 8
  simultaneous `ConsumeMagic` goroutines at the same nonce and asserts exactly
  one wins. The core single-use invariant of magic-link mode.
- `TestMagicCodeConcurrentGuessesNeverExceedMax` (`internal/store`) fires 20
  simultaneous wrong sign-in codes at one link and asserts exactly 5 are
  compared. The brute-force bound of the six-digit code.
- `TestReturnToForeignHostFallsBack` (`internal/httpapi`): even though
  `return_to` is signed inside the magic link, the post-login redirect
  re-checks the allowlist. An attacker who got a victim to submit `/magic`
  with `return_to=https://evil.com/` can't pivot.

Password mode has its own suites for the code handoff, per-application access,
the admin console, back-channel delivery and the last-administrator guard.

## Tools

```bash
make build     # compile auth-server + auth-admin into ./bin
make run       # build + start with local .env.local
make test      # go test ./... + operator shell tests
make lint      # gofmt -s check + pinned golangci-lint
make check     # lint + vet + build + test (pre-push gate)
make smoke     # end-to-end flows against throwaway databases
make tidy      # go mod tidy
make clean     # rm -rf bin
```

## Deploying to production

On a fresh Fedora/RHEL box:

```bash
curl -fsSL https://raw.githubusercontent.com/ElcanoTek/auth/main/install.sh | sudo bash
```

The installer downloads the newest signed GitHub release, verifies it, and
starts the interactive bootstrap. The box gets only the two binaries, the
root-owned operator files they carry (`/usr/local/bin/auth` and
`/usr/local/lib/auth/`) and its configuration and data: no source checkout, no
compiler, no GitHub credential. If you prefer to inspect the installer first,
download [`install.sh`](install.sh) and run it with `sudo bash`.

`bootstrap.sh` is interactive. It asks for the hostname and login mode; magic
mode additionally asks for its cookie domain and email provider:

1. **Hostname** (e.g. `auth.example.com`)
2. **Login mode**: `password` for a new deployment or `magic` for a legacy
   shared-cookie stack.
3. In magic mode, **cookie domain** and **email provider**.

Plus a yes/no for "set up Caddy + Let's Encrypt for this hostname?". The
script generates the Ed25519 signing keypair (and prints the public key to
copy to verifying services), verifies the release's keyless Sigstore
signatures, drops a systemd unit, optionally provisions Caddy, opens 80/443 in
firewalld, and installs `/usr/local/bin/auth` for operations.

Day-to-day:

```bash
auth user create alice@example.com   # password mode: provision an account
auth user admin alice@example.com on # let them open the admin console
auth user fleet alice@example.com --admin  # grant Fleet as Fleet Admin (or --chat <role> --ops <role>)
auth user delete alice@example.com   # delete: kept 30 days, `auth user create` restores it
auth app create <id> <callback>      # register an application
auth app team-sync fleet on          # send Auth's teams to Fleet (one way; a Fleet that has teams: import-teams first)
auth team rename Trading Research    # rename a team on every account, and in Fleet keeping its shares
auth domain add example.com          # magic mode: allow an email domain
auth pubkey                          # print AUTH_SIGNING_PUBKEY for verifiers
auth restart                         # pick up new .env.local
auth logs                            # journalctl -fu auth-server
auth backup                          # online sqlite snapshot
auth doctor                          # read-only box check; add --json for a machine report
sudo auth doctor --repair            # fix env and data-dir mode; start a stopped unit
auth update                          # fetch + verify signed release + restart (auto-rolls-back a bad release)
sudo auth bootstrap                  # change the setup: re-run the installer's questions
```

See **[docs/DEPLOY.md](docs/DEPLOY.md)** for the full walkthrough, the
password-mode rollout checklist, the admin console, backup and restore, TLS
options, secret rotation, and uninstall.

See **[docs/INTEGRATION.md](docs/INTEGRATION.md)** for how an application or
service verifies identity in each mode, plus a checklist for new services.

## Token format

**Magic-link mode.** The session cookie value is
`base64url(payload_json).base64url(ed25519_sig)`. Payload is
`{"typ":"session","sid":"…","email":"…","tenant":"…","iat":…,"exp":…}`. The
signature is Ed25519 over the base64url body string. Magic links use the same
envelope with `"typ":"magic"`, so a verifier must check `typ` (see
[docs/INTEGRATION.md](docs/INTEGRATION.md), "Pattern B: what to verify").

Signing is asymmetric: auth-server holds the private key (`AUTH_SIGNING_KEY`)
and is the only party that can mint a token. Verifying services hold only the
public key (`AUTH_SIGNING_PUBKEY`), enough to validate a cookie, never to
forge one. The public key is safe to distribute, and a leak there can't
impersonate anyone. Services that verify on their own need about 50 lines plus
the public key; `internal/token/token.go` is the Go reference.

**Password mode.** The central session is an opaque 256-bit token stored only
as its SHA-256 hash; the browser holds it in a host-only cookie. Identity
reaches an application as an EdDSA-signed `id_token` (standard claims: `iss`,
`sub`, `aud`, `iat`, `exp`, `nonce`, `auth_time`, `amr`, `acr`; the JOSE
header's `kid` names the signing key) and
sign-outs arrive as signed `logout+jwt` back-channel tokens, both verifiable
against `/jwks.json`.

## Layout

```
cmd/auth-server/         long-running HTTP service
cmd/auth-admin/          CLI behind the `auth` operator wrapper
internal/config/         env loading + validation
internal/token/          Ed25519-signed magic, session, identity and logout tokens
internal/store/          SQLite (modernc.org/sqlite, no CGO)
internal/password/       password policy + Argon2id hashing
internal/mfa/            TOTP, recovery codes, sealed authenticator secrets
internal/branding/       client bundle branding
internal/backchannel/    durable back-channel logout delivery
internal/provisioning/   durable application-access (grant/revoke) delivery
internal/email/          SendGrid / SMTP / stdout drivers
internal/httpapi/        HTTP routes; templates/ (pages) and static/
                         (CSS, JS, vendored Flag files) are embedded
deploy/                  systemd units + Caddy + operator CLI
scripts/                 bootstrap, update, doctor, envfile helpers, smoke tests
docs/AUTH_V2_IMPLEMENTATION.md  password-mode design and invariants
docs/DEPLOY.md           production walkthrough
docs/INTEGRATION.md      integration patterns and checklists
```

## Login UI

The sign-in, MFA, account and admin pages follow the Elcano frontend standard
(Tier A, see [`AGENTS.md`](AGENTS.md)): Go `html/template` pages in
`internal/httpapi/templates/`, plain CSS and JavaScript in
`internal/httpapi/static/`, all embedded in the binary with `//go:embed` and
served at `/assets/<content-hash>/…` with `Cache-Control: immutable`. Pages
carry no inline style or script; their Content-Security-Policy allows only
same-origin files that also carry the response's nonce.

The look comes from the **Flag** design system (`ElcanoTek/flag`):
`internal/httpapi/static/flag/` holds byte-identical copies of Flag's tokens,
theme controller and fonts, pinned with their hashes in
[`flag.lock`](flag.lock). `auth.css` reads Flag's tokens; it never names a
colour, face or size that Flag already defines. Update the copies with
`scripts/flag-sync.sh sync ../flag`, never by hand; CI and `go test` fail on
any drift.

The faces are Flag's **Nebula Sans** (SIL OFL 1.1) for UI and **Hack** (MIT +
Bitstream Vera) for codes and keys, self-hosted from the binary. No Google
Fonts, no CDN: an external font or script on a login page is both a privacy
leak and a third party in the login path. The licence texts ship and are
served next to the font files, as both licences require.

## Why not a hosted provider?

Hosted identity services (Clerk, Stytch, WorkOS and similar) are a good fit
for many teams. Auth exists for deployments that prefer a small surface they
own: sessions stay out of a third party's hot path, one email provider account
can serve the whole stack, and there is no per-user pricing. SAML and upstream
identity federation are not supported today.

## Security

Auth keeps private signing material, client secrets, password hashes,
authenticator seeds, and live sessions out of Git:

- Application secrets are displayed once and stored only as SHA-256 hashes.
- Passwords are hashed with Argon2id; authenticator seeds are sealed with
  AES-256-GCM under a separate deployment key.
- Password-mode browser sessions are opaque, host-only, `HttpOnly`,
  `SameSite=Lax`, and `Secure` by default.
- Authorization codes are short-lived, single-use, callback-bound, and require
  S256 PKCE; signed assertions publish their verification keys through JWKS.
- CI scans every checked-out file and the full Git history with gitleaks,
  including on documentation-only changes. Local `.env` files, SQLite
  state, and build outputs are ignored.

The full operational threat model and hardening checklist live in
[`docs/DEPLOY.md`](docs/DEPLOY.md). Please report vulnerabilities privately as
described in [`SECURITY.md`](SECURITY.md).

## Contributing

Contributions are welcome. See [`CONTRIBUTING.md`](CONTRIBUTING.md) for the
local checks, repository map, and pull-request expectations.

## License

Auth is available under the [MIT License](LICENSE). Bundled third-party
material keeps its own licence; [`NOTICE`](NOTICE) lists it: the vendored Flag
design-system files (MIT), the Nebula Sans fonts (SIL Open Font License 1.1),
the Hack fonts (MIT + Bitstream Vera License), the icon sprite (icons: some
glyphs in Flag's core-icons.svg are drawn after Lucide (https://lucide.dev),
ISC License — the full notice is retained at the top of the vendored sprite,
`internal/httpapi/static/flag/icons/core-icons.svg`), and the QR encoder in
`internal/mfa/qr/`, derived from boombuler/barcode under the MIT License in
[`internal/mfa/qr/LICENSE`](internal/mfa/qr/LICENSE).
