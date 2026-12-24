# Deploying Auth on a fresh Fedora box

This is the **central login service** for a set of applications. The deploy
model assumes:

- One Fedora server (tested on **Fedora 39+**; should work on RHEL /
  AlmaLinux 9+).
- Has a public auth hostname. Legacy magic-link deployments may share a parent
  domain with their apps; password deployments deliberately use host-only
  Auth and application cookies.
- Caddy in front for TLS — same Caddy that serves the other services
  can host this one too.
- SQLite for state (no database to provision).
- SendGrid or SMTP for legacy magic-link mode, or optional security notices
  in password mode. Password sign-in needs no email provider.

## TL;DR — one command

On a fresh Fedora box:

```bash
curl -fsSL https://raw.githubusercontent.com/ElcanoTek/auth/main/install.sh | sudo bash
```

That downloads the newest signed release from GitHub, verifies it
([Signed releases](#signed-releases)), has the verified `auth-admin` write the
operator files it carries, and hands off to the interactive bootstrap below.
There is no `git clone`, nothing is compiled on the box, and no GitHub
credential is needed. `sudo bash -s -- --tag vYYYY.MM.DD.N` installs a specific
release. To inspect before running, download [`install.sh`](../install.sh) and
execute it with `sudo bash`.

`bootstrap.sh` is interactive by default. It asks for:

1. **Hostname** — `auth.example.com` for prod, or `localhost` for dev (no
   default on a fresh box; a re-run offers the current one).
2. **Login mode** — `password` (the default for a new install) or `magic` for
   a legacy shared-cookie stack (kept on re-runs).
3. **Client bundle** — the client's config repository (git URL or local
   path) for branding, or blank for the default look; then the **brand
   name** used in prose, defaulting to the bundle's wordmark.
4. In magic mode, **cookie domain** — auto-guessed from the hostname (e.g.
   `auth.example.com` → `example.com`). The cookie will ride to
   every subdomain of this. Just confirm.
5. In magic mode, **email driver** — `sendgrid` (recommended), `smtp`, or `stdout`
   (dev only — prints the magic link to the journal). For SendGrid,
   you'll also enter your verified sender address and API key.

Plus a yes/no for "Set up Caddy with Let's Encrypt for this hostname?".

Everything else — the `AUTH_SIGNING_KEY` keypair, the `auth` system user,
`/opt/auth/data`, systemd unit, firewalld, Caddy — is handled for you.

The script is idempotent. Re-running it (`sudo auth bootstrap`) preserves your `.env.local`,
the SQLite file under `data/`, and the domain allowlist, then picks
up where it left off.

### Non-interactive install (agents, Ansible, CI)

Every prompt honors an `AUTH_BOOTSTRAP_*` env var. Set
`AUTH_BOOTSTRAP_NON_INTERACTIVE=1` and the installer runs hands-off (a
client bundle is optional: leave `AUTH_BOOTSTRAP_CLIENT_CONFIG` unset for the
default look). Download the installer first, then:

```bash
curl -fsSLO https://raw.githubusercontent.com/ElcanoTek/auth/main/install.sh
sudo env \
  AUTH_BOOTSTRAP_NON_INTERACTIVE=1 \
  AUTH_BOOTSTRAP_HOSTNAME="auth.example.com" \
  AUTH_BOOTSTRAP_LOGIN_MODE="magic" \
  AUTH_BOOTSTRAP_COOKIE_DOMAIN="example.com" \
  AUTH_BOOTSTRAP_ALLOWED_DOMAINS="example.com,partner.example" \
  AUTH_BOOTSTRAP_EMAIL_DRIVER="sendgrid" \
  AUTH_BOOTSTRAP_EMAIL_FROM="Sign in <login@example.com>" \
  AUTH_BOOTSTRAP_SETUP_CADDY=y \
  AUTH_BOOTSTRAP_USE_LETSENCRYPT=y \
  AUTH_BOOTSTRAP_LE_EMAIL="ops@example.com" \
  AUTH_BOOTSTRAP_SENDGRID_API_KEY="$SENDGRID_KEY" \
  bash install.sh
```

Read the SendGrid key into `SENDGRID_KEY` first with `read -rs SENDGRID_KEY`
(silent, so it stays out of the terminal and the shell history). It still
travels to the script through `env`'s argument list, which other processes on
the box can read for the moment the command starts; on a shared box, prefer
the interactive prompt, which never puts the key in an argument.

For a new password-mode client, omit all magic-link settings:

```bash
sudo env \
  AUTH_BOOTSTRAP_NON_INTERACTIVE=1 \
  AUTH_BOOTSTRAP_HOSTNAME="auth.client.example" \
  AUTH_BOOTSTRAP_LOGIN_MODE="password" \
  AUTH_BOOTSTRAP_SETUP_CADDY=y \
  AUTH_BOOTSTRAP_USE_LETSENCRYPT=y \
  AUTH_BOOTSTRAP_LE_EMAIL="ops@example.com" \
  bash install.sh
```

On a box that already runs Auth, end either command with `auth bootstrap`
instead of `bash install.sh`.

`AUTH_BOOTSTRAP_HOSTNAME` and, in magic mode, the cookie domain are required;
a missing `AUTH_BOOTSTRAP_LOGIN_MODE` means `password` on a fresh box, a
missing `AUTH_BOOTSTRAP_CLIENT_CONFIG` means the default look, and with a real
hostname Caddy and Let's Encrypt are set up unless
`AUTH_BOOTSTRAP_SETUP_CADDY=n` / `AUTH_BOOTSTRAP_USE_LETSENCRYPT=n`. Add
`AUTH_BOOTSTRAP_CLIENT_CONFIG="https://github.com/<org>/<client>-config.git"`
and `AUTH_BOOTSTRAP_BRAND_NAME="Northwind"` for a branded install (the box
needs git and a read-only credential for that repository first, see "Branding
from the client bundle"). The `AUTH_SIGNING_KEY` keypair is auto-generated regardless —
if you want to pin one (e.g. to keep the same key on a new box),
pre-set `AUTH_SIGNING_KEY` in the environment before invocation; the
bootstrap derives and prints the matching public key either way.

Bootstrap also names the box after the service: when the static hostname is an
unset cloud-image default (exactly `vultr.guest`, `localhost` or
`localhost.localdomain`) it runs `hostnamectl set-hostname` with the auth hostname,
writes `/etc/cloud/cloud.cfg.d/99-preserve-hostname.cfg` so cloud-init does not
reset it, and points the loopback lines in `/etc/hosts` at the new name. Any
other hostname is treated as deliberate and left alone (bootstrap prints the
command to change it). `AUTH_SET_HOSTNAME=1` forces the rename;
`AUTH_SET_HOSTNAME=0` skips the step.

Bootstrap also uninstalls Cockpit (`dnf -y remove 'cockpit*'`) when `cockpit-ws`
is installed: the Vultr Fedora image ships its root-capable web login on :9090,
and these boxes are administered over ssh only. `AUTH_KEEP_COCKPIT=1` keeps it;
without rpm or Cockpit the step does nothing, and a failure only warns.

Bootstrap also makes SSH key-only. Vultr's cloud-init writes
`/etc/ssh/sshd_config.d/50-cloud-init.conf` with `PasswordAuthentication yes`;
the Vultr startup script `elcano-key-only-ssh` turns that off at first boot,
and bootstrap is the net for a box built without it. It writes
`/etc/ssh/sshd_config.d/01-no-password-login.conf` (`PasswordAuthentication no`,
`KbdInteractiveAuthentication no`, `PermitRootLogin prohibit-password`; it sorts
first, and sshd keeps the first value it reads), checks it with `sshd -t`
(removing it again if that fails) and reloads sshd. When root and `/home/*`
have no authorized key between them (counted from the effective
`AuthorizedKeysFile`), it only warns: key-only with no key would lock everyone
out. If `sshd -T` still allows passwords afterwards, an earlier directive wins
(for example `PermitRootLogin yes` above the `Include` line in
`/etc/ssh/sshd_config`); bootstrap warns and leaves `sshd_config` for you to
fix. `AUTH_KEEP_SSH_PASSWORDS=1` skips the step; a box without sshd or
`/etc/ssh/sshd_config.d` is left alone, and it never fails the install.

## What you get

- `/opt/auth/` — the two binaries in `bin/`, the signed `release.json` that
  names them, `.env.local`, and the SQLite file under `data/state.db`.
- Dedicated `auth` system user, `nologin` shell. It owns only `data/`;
  everything root runs is root-owned. See
  [File ownership](#file-ownership).
- Two systemd units:
  - `auth-server.service` — the Go service on `127.0.0.1:9000`.
  - `auth.target` — one-liner for "bring this up/down".
- `/usr/local/bin/auth` — operator CLI for domain/user management
  and service control — and `/usr/local/lib/auth/`, the scripts behind it
  (`update.sh`, `doctor.sh`, `bootstrap.sh`, `lib/`), the `cosign.lock` pin,
  the systemd units, Caddyfile and motd in `deploy/`, and
  `env.local.example`. Every release's `auth-admin` carries its own copy
  (`auth-admin extract-deploy <dir>` writes it), so they always match the
  installed binaries.

There is no source checkout and no Go or Node on the box; `auth doctor`
reports either as a warning.
- Optional: Caddy at `80/443` with automatic Let's Encrypt.

## File ownership

The service user must not be able to change anything root executes or
sources, so the installed tree follows one rule, enforced by
`scripts/lib/layout.sh` on every bootstrap and update (an install made
under the earlier, service-owned layout is migrated in place the first time
the new `update.sh` runs; see [Upgrading](#upgrading)):

| Path | Owner | Mode | Why |
|---|---|---|---|
| `/opt/auth/` | `root:root` | `0755` | holds only what is listed here |
| `/opt/auth/bin/auth-server`, `auth-admin` | `root:root` | `0755` | the service and the CLI execute them |
| `/opt/auth/release.json` | `root:root` | `0644` | the verified manifest of the installed release; `auth update` compares versions with it and `auth doctor` checks both binaries against it |
| `/usr/local/bin/auth`, `/usr/local/lib/auth/` | `root:root` | `go-w` | root runs the CLI, `update.sh`, `doctor.sh` and `bootstrap.sh` and sources `lib/*.sh` from here |
| `/opt/auth/.env.local` | `root:auth` | `0640` | root writes it (`auth env edit`), the service reads it through the group |
| `/opt/auth/data/` | `auth:auth` | `0700` | the only place the service writes: `state.db` and `backups/` |
| `/var/cache/auth-release/` | `root:root` | `0700` | the pinned `cosign` (`cosign.lock`) and the 5 newest verified releases, for a rollback |
| `/opt/auth-client/` (bundle checkout) | `root:root` | `go-w` | root pulls it with hooks disabled; a service-writable `.git/hooks` would run as root at the next pull |

`AUTH_DATA_DIR` may stay at `/opt/auth/data` or point outside `/opt/auth`.
An outside directory is never created or claimed by the installer (the
setting comes from a file the service user could once write): it must
already exist, owned by `auth`, under root-owned parents, and the unit needs
a drop-in adding it to `ReadWritePaths`. Any other path inside `/opt/auth`
is refused, because the ownership pass could not protect it.

Bootstrap and `auth update` download the signed release binaries
(`auth-server` and `auth-admin`) into a root-private `0700` staging directory,
verify them as described under [Signed releases](#signed-releases), and install
the binaries as `root:root 0755`. `auth user|domain|app|audit|mfa|keygen|pubkey` and
`auth backup` run `auth-admin` and `sqlite3` as `auth` (root reads
`.env.local` and passes the needed settings through the environment, never
on a command line), so the database never acquires root-owned files.
`auth env check` reports any deviation from the table.
`scripts/test/layout_test.sh` (run as root on a scratch box) exercises all of
this end to end against a throwaway system user: migration of a
service-owned tree with planted files, idempotent re-run, rollback, the CLI
running as the service user, and a fresh non-interactive bootstrap.

## Why not containers?

One tiny service, a SQLite file, systemd and journalctl. Containers buy reproducibility + isolation at the cost
of image builds + registries + extra mental overhead. For a service
this small, the cost doesn't pay off.

`auth restart`, `auth logs`, `auth backup`, and `auth doctor` cover the
operator surface. `auth doctor` is read-only (add `--json` for a machine
report). Run as root, it also warns when `sshd -T` still accepts passwords
(see the key-only SSH step above). `sudo auth doctor --repair` only fixes `.env.local` and data-directory
ownership and starts a stopped `auth-server`; it does not pull, upgrade, or
create the database.

## First password-mode client: rollout checklist

Order matters. Auth first, then each application. Every step is one command or
one edit; nothing here is optional for the first sign-in to work.

**On the Auth host**

1. Deploy or update Auth (`sudo auth update`) so it carries the current
   protocol (applications require the `exp` claim on logout tokens). A box
   that was just bootstrapped is current: skip this step and the next.
2. Set the mode and issuer in `/opt/auth/.env.local`, then `auth restart`:
   `AUTH_LOGIN_MODE="password"`, `AUTH_ISSUER_URL="https://auth.<client>"`.
   The password cookie name must keep its `__Host-` prefix in production.
   (Bootstrap writes both; this is for a box converted from magic mode.)
3. Print the public key every application will need:
   `auth pubkey` → the `AUTH_SIGNING_PUBKEY=...` line.
4. Create the first account and make it an administrator:
   `auth user create admin@<client>` then `auth user admin admin@<client> on`.
   The person must change the temporary password at first login; after
   that they can open the web admin console at `https://auth.<client>/admin`
   and create every other account from there (see "Admin console" below).
   A new password-mode deployment starts with the two-factor policy
   **Required for administrators**: bootstrap sets it when no policy was
   ever stored and no account exists yet (`auth mfa policy --if-new admins`),
   and its summary shows the policy in force. If it cannot set it (after a
   few tries) the install fails with that message, and Auth is installed and
   running: run `sudo auth mfa policy admins` before creating the first
   account. So right after the password
   change the first administrator sets up an authenticator before getting
   in. A box whose policy was set before, or that already had accounts, is
   left as it is; check it with `auth mfa policy`, and if it still says
   Optional, have every administrator set up their authenticator
   (**Settings** on their own row in the console has a **Set up** button,
   and the page itself is `/account/security`), then run
   `auth mfa policy admins`.
5. Register each application with its exact callback and logout URLs, then its
   back-channel endpoint. One client ID and secret per deployment; never share
   a secret between applications or between clients:
   ```bash
   auth app create explorer https://explorer.<client>/auth/callback https://explorer.<client>/signed-out
   auth app set-backchannel explorer https://explorer.<client>/auth/backchannel-logout
   auth app create lens https://lens.<client>/auth/callback
   auth app set-backchannel lens https://lens.<client>/auth/backchannel-logout
   auth app create fleet https://fleet.<client>/api/auth/oidc/callback
   auth app set-backchannel fleet https://fleet.<client>/api/auth/backchannel-logout
   ```
   Copy each `AUTH_CLIENT_SECRET` immediately; it is shown once.

   Then grant the first account its applications, because an account may
   only sign in to applications it has been given (see "Per-application
   access"): `auth user access admin@<client> explorer on`, and the same for
   `lens`. Grant Fleet with its permissions, as the console's Add user and
   Access popups do; a bare `auth user access <email> fleet on` sets none,
   and Fleet then makes the account a Chat member. Switch Fleet's team sync
   on first (a new Fleet has no teams yet; see "Fleet team sync"), so the
   account's team reaches Fleet with its roles:
   ```bash
   auth app team-sync fleet on
   auth user fleet admin@<client> --admin    # Fleet Admin: chat admin + ops admin
   auth user show admin@<client>             # fleet permissions: Fleet Admin (chat admin, ops admin)
   ```
   `--admin` is the console's **Fleet Admin** (full permissions in both Chat
   and the Ops Center). Anyone else takes `--chat viewer|contributor --ops
   none|viewer|contributor`, the console's Chat and Ops choices. The command
   grants Fleet if needed, keeps the account's other applications, and
   changes nothing when rerun with the same permissions. It refuses, and
   changes nothing, when no `fleet` application is registered or its team
   sync is off. Every Elcano administrator who deploys or supports the
   client gets the same: `auth user admin <email> on`,
   `auth user team <email> Elcano` and `auth user fleet <email> --admin`.
   From here on the admin console does this with checkboxes.

   A direct visit to Auth (no application in the picture) lands on the
   signed-in page at `/account`; a visit that started at an application goes
   straight back to it after sign-in and never sees that page. In password
   mode the magic-mode `home.<cookie-domain>` landing is not derived, so only
   an explicit `AUTH_DEFAULT_RETURN_TO` changes where a direct visit lands.

   The signed-in page at `/account` shows the Admin tile plus a quick-link tile
   for each known application family (`home`, `fleet`, `fleetdev`, `pages`,
   `keel`, `manifest`, `voice`, `explorer`, `lens`) that is registered and
   enabled on this deployment. Applications that are not registered or are
   disabled do not appear on `/account`. For an enabled application, its tile
   is live when **the signed-in account has access to it** and greyed out
   otherwise. Each tile links to the **origin** of the registered callback
   (`/` for most families, `/internal` for `home`). The family is read from the
   ID only: the exact ID wins; otherwise exactly one `<family>-<suffix>` ID
   (`explorer-northwind`) stands in. Two suffixed IDs and no exact one is
   ambiguous, so that tile is omitted and the server log says why. The
   Admin tile opens Auth's own console and is live for administrators only.

**On each application host**

6. Set the central-auth variables in the application's `.env` (names differ
   per app; see its DEPLOYMENT.md): mode `central`, `AUTH_ISSUER_URL`, the
   app's public origin, `AUTH_CLIENT_ID`, `AUTH_CLIENT_SECRET`, and
   `AUTH_SIGNING_PUBKEY` from step 3. Explorer and Lens refuse to start in
   central mode without a valid public key. Fleet's OIDC client reads
   `FLEET_OIDC_ISSUER`, `FLEET_OIDC_CLIENT_ID`, and `FLEET_OIDC_CLIENT_SECRET`;
   **leave `AUTH_SIGNING_PUBKEY` unset on Fleet.** On Fleet that variable
   also switches on Fleet's legacy magic-link button, which password-mode
   Auth cannot complete (it never mints the shared magic-link cookie), so
   users would see a second sign-in button that dead-ends. Fleet verifies back-channel logout tokens from Auth's
   `/jwks.json` alone, so the only cost is that Fleet must be able to reach
   the Auth host when a logout arrives (Auth retries failed deliveries for
   seven days).
7. Deploy application versions that accept signed application-access events
   **before** enabling this Auth version. Then grant applications in Auth.
   Auth durably provisions Explorer/Lens's local allowlist and Fleet's Chat/Ops
   membership; no second per-host grant is required. Sign-in without an Auth
   grant remains a 403, not a login failure. Keep each application's local
   access CLI only as a recovery tool.
8. Restart the application and sign in once end to end.

**Verify before handing over**

9. `auth app show <id>` for each application: enabled, correct URLs, no
   undelivered back-channel events.
10. `auth user disable admin@<client>` then reload the application: the
    session must end within seconds, not at idle timeout. Re-enable with
    `auth user enable`.
11. `auth audit list 20`: expect `login.succeeded`, `authorization.code_issued`,
    `authorization.code_exchanged`, and `account.disabled` rows from the steps
    above, none attributed to the wrong application.

**If the client fronts hostnames with a proxying CDN** (Cloudflare "orange
cloud"), read "Password mode: client IP and audit retention" below before
step 2: without Caddy `trusted_proxies` and the real-client header, every
visitor shares one rate-limit bucket. DNS-only Cloudflare needs no change.

## Password-mode application setup

Create each person centrally and register each deployment as its own
confidential client. Do not reuse a client secret between two clients, or
between Explorer and another application:

```bash
auth user create alice@example.com
auth app create explorer-northwind \
  https://explorer.northwind.example/auth/callback \
  https://explorer.northwind.example/signed-out
auth app set-backchannel explorer-northwind \
  https://explorer.northwind.example/auth/backchannel-logout
```

Copy the displayed `AUTH_CLIENT_ID` and `AUTH_CLIENT_SECRET` to that Explorer
instance. The secret is shown once; Auth stores only its SHA-256 hash. Useful
operations:

```bash
auth app list
auth app show explorer-northwind
auth app rotate-secret explorer-northwind
auth app clear-backchannel explorer-northwind
auth app disable explorer-northwind
```

### Deleting an account

There is no delete in the admin console; it is a CLI operation:

```bash
auth user delete alice@example.com
```

In one transaction the account loses every application (each one is told,
so Fleet disables its copy of the user), is disabled and signed out
everywhere, loses its password, authenticator, recovery codes and
administrator flag, and is marked deleted. It then disappears from the
console, from `auth user list`'s account table and from every command, and
cannot sign in. The last enabled administrator cannot be deleted. (`auth
user del` is a different, older command: it only removes an email from the
magic-link login audit and never touches an account.)

A deleted account is kept for 30 days and listed under DELETED ACCOUNTS in
`auth user list` (`auth user show` still describes it). Creating an account
with the same email in that time, from the CLI or the console, restores it
under the same ID with its audit history, team, two-factor requirement and
per-application roles. It comes back with a new invite link (or, from the
CLI, the new temporary password), no
authenticator (they enroll again), no administrator flag and no applications
until they are granted again.

Rolling Auth back to a release from before account deletion is safe: with no
password, a deleted account is invisible to the older `auth` commands and
console, so nothing there can re-enable it.

After 30 days the server's sweep removes the account for good, together with
everything tied to it; its audit events stay without an account. The sweep
waits while an application has not yet acknowledged the lost access,
including one with no back-channel receiver set (it is told when one is),
and `auth user list` names that application; until then a create still
restores the account. The application's own data, such as
Fleet's user and its chats, is not touched: delete that in the application
(`fleet chat user del`, `fleet sched user del`).

### Emailed invites and password resets

With an email driver configured (`ses` for client deployments, or `sendgrid`
or `smtp`), people choose their own password through a one-time link. The
console never shows or takes a temporary password, so no administrator ever
holds anyone else's password (a request asking for one is refused); a
temporary password is the operator CLI's alone (`auth user create`,
`auth user set-password`). Without email the console cannot add accounts or
reset passwords and says to use the CLI.

- **Add user** emails an invite, "You have been invited to Fleet for X",
  where X is `AUTH_BRAND_NAME` (never the bundle's wordmark). The account
  gets a random password nobody sees, so nobody can sign in to it until its
  owner chooses one through the link.
- **Reset password** emails a reset link. The current password stops working
  at once and every session is signed out, as before; the person chooses the
  next one. It is never
  offered for one's own account (the store refuses it too): an administrator
  who has lost their password asks another administrator, or the operator
  runs `auth user reset-password` on the box. The same holds for Reset
  two-factor. With email two-factor, this is what keeps the password and
  the code from both coming out of one mailbox on the person's own request.
- **Settings** shows each link's state (sending, emailed and until when,
  expired, or why it failed) and **Send a new link** for an account still
  waiting to choose its password. A new link replaces the old one, which stops
  working; one per minute at most. The table flags "Email failed" and "Link
  expired".
- From the server: `auth user invite <email>` creates the account and queues
  the invite (for an invited account, it sends a new link), and
  `auth user reset-password <email>` resets and queues the link. `auth user
  show` reports the link. Both refuse unless the running server is sending
  links (it records that every minute): after setting the email driver,
  `sudo auth restart` first, or a reset would leave the account with no
  password and no link.

How a link behaves:

- It is `https://<auth host>/set-password#<token>`, with 256 random bits in
  the token. The token is after the `#`, which a browser never sends to a
  server, so it is in no server or proxy log and no Referer; the page's script
  moves it into a form post and takes it out of the address bar. The page needs
  JavaScript. The browser's own history may still record the full link, and
  mail gateways that rewrite links (Microsoft Safe Links, Mimecast, Proofpoint)
  carry it inside their own URL: that is why it works once and expires.
- Opening the link only shows the form. Mail scanners that open links
  therefore cannot use it up; only saving a password does.
- It works once: invites for 7 days, resets for 24 hours, from when the email
  is sent. It stops working when the password is set any other way, when the
  account is disabled or deleted, or when a newer link is sent.
- Saving a password through it signs the account out everywhere and sends the
  browser to sign in with the new password, where two-factor sign-in applies as
  usual. A link never signs anyone in by itself.
- The database keeps only the token's SHA-256. The token is created when the
  email is sent, so it exists only in the email; a failed send retries with a
  new one (5 attempts over about 1.5 hours; a refusal SES will repeat fails at
  once) and the console shows the error, with any email address in it
  removed. A send under way when Auth stops finishes and is recorded, so a
  restart does not send a second link.
- A link that no server sent within its lifetime (email switched off, or a
  server not restarted) is never sent late: it shows as failed in Settings,
  and Send a new link starts over.
- Triggers in the database withdraw a link whenever the password changes, the
  password is removed, or the account is disabled or deleted, whichever
  release made the change. After rolling back to a release from before
  schema v16, leave the `password_links` table in place: dropping it without
  its three `password_links_*` triggers makes every password change, disable
  and delete fail until Auth with links starts again and recreates it.
- Opening links is rate limited per source address
  (`AUTH_PASSWORD_RATE_PER_IP`).

Configuration (`.env.local`, then `sudo auth restart`):

```bash
AUTH_EMAIL_DRIVER="ses"
AUTH_EMAIL_FROM="Acme sign-in <signin@acme.example>"
AUTH_SES_REGION="us-east-2"
AUTH_SES_ACCESS_KEY_ID="AKIA..."
AUTH_SES_SECRET_ACCESS_KEY="..."
# optional: an SES configuration set for bounce and complaint events
# AUTH_SES_CONFIGURATION_SET="auth"
```

The key belongs to an IAM user for this one purpose, allowed to send only from
that From address on the client's verified SES domain:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": "ses:SendEmail",
    "Resource": "arn:aws:ses:us-east-2:<account>:identity/acme.example",
    "Condition": {"StringEquals": {"ses:FromAddress": "signin@acme.example"}}
  }]
}
```

A leaked key can then send sign-in mail as that one address and nothing else.
With `AUTH_SES_CONFIGURATION_SET`, add the set
(`arn:aws:ses:<region>:<account>:configuration-set/<name>`) to `Resource`:
SES checks it too, and without it every send is refused.
production-support's tenant email tooling creates the user and installs the
key without it passing through a terminal or chat. Links carry `ses:no-track`, and the SendGrid driver
turns click and open tracking off on every message, so neither provider
rewrites a link through its tracker; an SMTP relay may still rewrite links,
which is one more reason to use `ses`. `auth-server -check-config` and `auth doctor` check the settings'
shape; the first send (or a resend to yourself) proves the key.

The authorization request must use the exact registered callback and S256
PKCE. Codes contain 256 random bits, live for 60 seconds, are single-use, and
remain bound to the central browser session that authorized them. Discovery is
at `/.well-known/openid-configuration`; current and overlapping Ed25519 keys
are at `/jwks.json`.

For signing-key rotation, place the old base64 public key in
`AUTH_SIGNING_PREVIOUS_PUBKEYS`, install the new private signing seed, restart,
and keep the old public key published for at least the configured assertion
lifetime (five minutes by default). Then remove it and restart again.
Explorer, Lens, and Fleet read the published `/jwks.json` (cached ten minutes,
refreshed on an unknown `kid`), so no application env edit is needed for a
rotation. Explorer and Lens keep their static `AUTH_SIGNING_PUBKEY` as an
offline fallback; Fleet has none (step 6 above).

Back-channel endpoints receive a signed `logout_token` form field. Auth stores
the event and each delivery before the account mutation commits, leases due
deliveries to one worker, and retries non-2xx/network failures. Each attempt
signs a fresh token (`iat` now, `exp` five minutes later, constant `jti`), so a
retry hours after the revocation is still accepted; a redirect from the
endpoint counts as a failure and is never followed. Delivered rows are swept
after a day. Undelivered rows retry with capped backoff for seven days, then
stop; `auth app show <id>` lists undelivered events with their last error so a
dead or misregistered endpoint is visible. A code presented at `/token` a
second time (a replay) queues a back-channel logout for that user at that
application, ending whatever session the first exchange produced. Do not put the
back-channel route behind application login; its Ed25519 signature, exact
issuer/audience, and replay-safe `jti` are the authentication boundary.

### Fleet team sync

Sends each account's Auth team to Fleet; nothing comes back (membership flows
one way, [INTEGRATION.md](INTEGRATION.md#team-sync)). A Fleet that signs in
through Auth changes no team itself, so team sync is part of that setup;
production-support's `register-auth-apps.sh` switches it on when it
registers a Fleet that has no teams yet.

1. Update **Fleet first**, to a build whose provisioning receiver accepts a
   team (a build without team support refuses a push that carries one).
2. A Fleet with **no teams**: `auth app team-sync fleet on`. Nothing is
   pushed now; each person's next grant or change carries Auth's team.
3. A Fleet that **already has teams**: grant its people Fleet in Auth first
   (the import skips anyone without a grant), then import its teams once,
   right after a complete export:
   ```bash
   fleet account-events export > fleet-accounts.jsonl        # on the Fleet host
   auth app import-teams fleet - < fleet-accounts.jsonl       # dry run
   auth app import-teams fleet - --apply < fleet-accounts.jsonl
   ```
   `set` rows take Fleet's team; `clear` rows are Auth accounts with no Fleet
   account, whose Auth team is removed; `skipped` rows change nothing. Review
   every `clear` and every `skipped`. `--apply` writes the teams in one
   transaction without pushing anything and switches team sync on; an
   `invalid` row (a team Auth cannot take) makes it apply nothing, so fix that
   team in Fleet and export again.
4. From then on, changing someone's team in Auth changes it in Fleet (and
   un-shares their team content there). `auth app show fleet` prints
   `team sync: on`. To stop: `auth app team-sync fleet off`; teams stay where
   they are and are no longer sent. Renames made while it is off wait, and go
   to Fleet in order when it is switched back on.
5. Renaming a team (console: Teams; CLI: `auth team rename <from> <to>`)
   renames it in Fleet too, keeping what is shared with it, as one message
   ([INTEGRATION.md](INTEGRATION.md#team-sync)). Fleet must be on a build
   that accepts it (it answers a `team_token` with 400 otherwise, and every
   push to Fleet then waits behind the rename): update Fleet before Auth.
   `auth app show fleet` lists a rename still waiting, with its last error.

### Silent sign-in check (`prompt=none`)

An application may add `prompt=none` to its `/authorize` request to ask
"sign this browser in only if it already has a central session". With a live
session Auth issues the code as usual; without one it never shows a form and
redirects back to the registered callback with `error=login_required` (or
`error=interaction_required` when the account is signed in but has to do
something at Auth first: a forced password change, a required enrollment, or
a second factor its session has not proven), plus the caller's `state` and
`iss`. Fleet uses this to try
SSO automatically on an anonymous visit and fall back to its own login page
when the answer is no.

### Re-authentication for a sensitive action (`prompt=login`, `max_age`)

An application that wants the password entered again before a destructive or
financial action adds `prompt=login` to an `/authorize` request, or
`max_age=<seconds>` to ask only when the sign-in is older than that
(`max_age=0` always asks). Auth then shows its login form although the
browser has a live central session, with a notice saying the application
asked; an account with a second factor proves it again. Signing in replaces
the session, and the request continues to the application with a code whose
`id_token` carries the new `auth_time`. The session is left alone until
then, so someone who closes the form is still signed in, and a link from
elsewhere cannot use `prompt=login` to sign a person out.

`auth_time` is when the person signed in for the session (the
`auth_sessions.auth_time` column). It is distinct from `last_seen_at`:
using a session moves the idle clock, never `auth_time`. A password change
keeps it, since the session continues. Sessions from before the column
existed have their creation time, which is when they signed in.

While the form is pending, the request Auth returns to carries two
parameters of Auth's own in place of `prompt=login`: `reauth_after` (the
Unix time of the demand) and, when the browser was signed in, `reauth_not`
(a short digest that names that session without being usable as it). Only a
different session, signed in at or after that time, gets a code; naming the
session rather than relying on the time is what lets a sign-in in the same
second as the original count. Applications never send either.

With `prompt=none`, a sign-in older than `max_age` answers
`error=login_required`. Any other `prompt` value (`consent`,
`select_account`, or several at once), a `max_age` that is not a plain
non-negative whole number, and either parameter sent twice, are refused: the
browser goes back to the registered callback with `error=invalid_request`,
the caller's `state` and `iss`. The application must check `auth_time`
itself before acting ([INTEGRATION.md](INTEGRATION.md)); discovery lists it
in `claims_supported` and both prompts in `prompt_values_supported`.

### Signing out (RP-initiated logout)

Signing out at any application means signing out of every application. After
ending its own session, Explorer, Lens or Fleet sends the browser to
`GET /logout?client_id=<its registered id>` on the Auth host. Auth revokes
every central session of that account (all devices), queues the signed
back-channel logout to every registered application with a back-channel
endpoint that the account has signed in to (an application it was never handed
to holds no session and is not told) in the same transaction,
clears its cookies and shows its login page with a "signed out" notice. The
form on `/account` does the same. Scope and timing, stated plainly:

- Application sessions end when each application's back-channel receiver
  accepts the event: immediately in practice (the deliverer runs at once and
  then every two seconds), and retried for up to seven days if an
  application is down. A sign-in that completed in the same instant as the
  logout can survive for one application session (24 hours).
- Central (password-mode) sessions and the application sessions built on
  them are covered. Fleet's own break-glass password sessions end too: Fleet
  folds a per-user salt, rotated when the back-channel event is honoured,
  into its password-session epoch. Legacy stateless magic-link cookies on
  other devices are not covered.
- Because the request is a plain GET, a hostile page can force a sign-out;
  that costs the user a login, not access, and is accepted in exchange for a
  click-free flow. Any registered client id is honoured (ids are public).

## Second factor (2FA)

Password mode can require an authenticator-app code (TOTP) after the
password. What people see:

- **Setting it up.** Signed in, a person opens **Security** from the
  signed-in page (`/account/security`), presses **Set up authenticator**,
  scans the QR code with any authenticator app (or types the key shown next
  to it), enters the six-digit code once, and is shown ten recovery codes,
  once. Every other session of that account is signed out at that moment;
  the one that enrolled stays. Changes on the Security page ask for the
  password (and current code) again when the sign-in is older than five
  minutes. Codes may be typed or pasted with spaces or dashes. A set-up
  code lasts ten minutes (and ends with a cancelled sign-in); a later
  attempt shows a new QR code, so an app used for both attempts lists the
  account twice, the entries look identical, and only one of them works
  (usually the newest, but the older one after a replacement that was
  scanned and never confirmed). Someone whose codes fail right after
  setting up usually has a stale entry: they try the other entry and delete
  the one that fails, or an administrator resets two-factor.
  The key shown under the QR code goes into the app, not the code box; the
  page says so when letters are entered there. A public guide at
  `/help/authenticator` (password mode only) explains two-factor sign-in
  and walks through Google Authenticator, Microsoft Authenticator, Bitwarden
  and 1Password, with screenshots and troubleshooting; the sign-in, set-up,
  sign-in code, step-up and Security pages link to it, so it is also the page
  to send someone who is stuck.
- **Signing in.** After the password, an enrolled account is asked for the
  current code (`/login/verify`); a recovery code works instead, once, and
  the signed-in page then says so. Five wrong codes end that sign-in attempt.
  No session exists until the code is accepted: the password alone never
  signs an enrolled account in.
- **Required accounts.** When the deployment policy or a per-user
  requirement (both set in the console, or with `auth mfa policy` and
  `auth user mfa-required` on the box) requires a factor the account lacks,
  sign-in continues straight into enrollment (`/login/enroll`); a forced first-login password change happens after an existing
  factor is proven and before enrollment. When email codes are available
  (an email driver is configured), enrollment first asks the person to
  choose a method, Authenticator app (recommended) or Email code, and
  Continue opens that set-up (`?method=app` or `?method=email`), with a link
  back to the choice; nothing is created or sent until then. Without email
  it opens the authenticator set-up directly. Existing sessions of an account that
  becomes required, and has no factor, are signed out immediately.
- **Turning it off.** Under the Optional policy a person may turn their own
  factor off from the Security page (a sign-in or step-up less than five
  minutes old is required; the step-up asks for the password and, for an
  enrolled account, the current code). A required
  account cannot; it can only replace the authenticator. A lost authenticator
  is an administrator reset (Settings → Reset two-factor in the console, or
  `auth user mfa-reset <email> --reason "..."` on the box), after which the
  account is signed out everywhere and must enroll again before it can sign
  in, whatever the policy: a reset never quietly returns an account to
  password-only.
- **Administering it.** The Accounts tab shows each account's two-factor
  status (Enabled, Enrollment required, Not enrolled) beside its status
  badge. **Two-factor policy** (top right of the table) chooses Optional,
  Required for administrators or Required for everyone and says, per
  choice, how many enabled accounts would have to enroll: those are signed out
  the moment a stricter policy is saved and enroll at their next sign-in;
  relaxing the policy removes nobody's authenticator. In each row's
  **Settings** popup, **Two-factor sign-in** shows the account's state and a
  **Require** / **Stop requiring** button for the per-account requirement
  (the strongest rule wins; the button is absent when the policy already
  requires it); the batch bar above the table requires it of several
  accounts at once. Every sensitive change in the console (see the admin
  console section) needs the acting administrator's own second-factor code
  (authenticator app, or email code) entered less than five minutes ago;
  otherwise a popup asks for the code (an administrator on email codes is
  sent one when it opens, with **Send a new code** to resend; that code
  proves the factor only and never stands in for the password the Security
  page asks for),
  then a second popup says what will change (for example "Change the
  two-factor policy from Optional to Required for administrators?") and
  **Confirm** makes it. **Create account** instead reopens Add user with
  everything that was typed. An
  administrator without an authenticator is sent to set one up first.
  A new password-mode deployment starts at Required for administrators
  (bootstrap, step 4 of "First password-mode client"). Recommended rollout
  for a deployment that is still Optional: have every administrator enroll
  from Security, then switch to Required for administrators.
- **Limits.** Five wrong codes end a sign-in attempt; ten failed factor
  attempts per account, and fifty per address, in fifteen minutes pause
  further attempts (the same counters as passwords, and they survive a
  restart); fresh enrollment secrets are capped at five per account, resets at
  ten per administrator, and factor attempts at a thousand across the
  deployment, all per fifteen minutes. Every limit is a cooldown, never a
  permanent lockout.
- **Emergency: the only administrator is locked out.** If the sole
  administrator loses their authenticator and recovery codes, nobody can
  reset them from the console. On the box, as root:
  ```bash
  auth user mfa-reset admin@<client> --reason "lost phone; identity verified by <how>"
  ```
  This is audited as `mfa.reset` by `cli:<your login>`, signs the account
  out everywhere, and leaves it in **Enrollment required**: the next sign-in
  goes straight to enrollment. Use it for identity recovery only; a password
  reset never removes a factor, and the CLI sends no notification (the audit
  log is the record). If the policy requires a factor of every administrator
  and none can enroll because the key is gone, restore `AUTH_MFA_KEY` from
  the `.env.local` backup first; without it the server refuses to start once
  factors exist, once the policy is anything but Optional, or once any
  account is individually required to use one (the refusal names which).
- **Notifications.** When the deployment has an email driver other than
  `stdout`, the account is emailed (never with codes or secrets) when an
  authenticator is set up, replaced or turned off, when an administrator
  resets it, and when a recovery code signs in. The audit log records the
  same events regardless (`mfa.*`, `login.recovery_code_used`,
  `admin.mfa_*`).
- **What applications see.** The identity claims report how the session was
  authenticated: `amr` is `["pwd"]`, `["pwd","otp"]` (authenticator) or
  `["pwd","mfa"]` (recovery code), and `acr` is `urn:elcanotek:loa:1` for a
  password alone or `urn:elcanotek:loa:2` with a second factor. An
  application that needs the factor can check them; none of the existing
  ones do.

Server configuration:

- `AUTH_MFA_KEY` is a base64 32-byte AES-256 key that seals every
  authenticator secret at rest. It lives only in `.env.local`, separate from
  the signing seed, and belongs in the same backup: without it no enrolled
  factor can be verified. `bootstrap.sh` generates it for password-mode
  installs; on an existing box run `auth mfa keygen`, paste the two lines
  into `.env.local` and `auth restart`. Unset, 2FA is simply unavailable; once
  any account holds a factor, the policy requires one, or an account is
  individually required to enroll, the server refuses to start without it.
  While it is unset the `auth` CLI refuses the changes that would lead
  there: a policy that requires 2FA, requiring it of an account, promoting
  an administrator who must then enroll, and enabling or restoring an
  account that requires it.
- `AUTH_MFA_KEY_ID` (default `1`) labels the key. To rotate, generate a new
  key, give it a new id, move the old pair to `AUTH_MFA_PREVIOUS_KEYS` as
  `id:key`, restart, and keep it there until every factor has been re-sealed
  (each successful verification re-seals under the active key). Then drop it.
- `AUTH_MFA_ISSUER` is the label authenticator apps show for the account
  (default the brand name); it may not contain `:`. Changing it affects only
  new enrollments.
- The server clock must be right: codes are valid for thirty seconds either
  side of now and nothing widens that. Fedora runs chronyd by default; keep it.
- Schema v6 adds the factor, transaction, policy and recovery-code columns on
  first start. Existing sessions stay valid: a password-only session is
  sufficient exactly while the account has no factor and no policy requires
  one, so nobody is signed out by the upgrade.

## Admin console (password mode)

`https://auth.<client>/admin` is the web console for administrators: accounts
whose flag was set with `auth user admin <email> on` (or "Make admin" in the
console itself). Everyone else gets a 404 there, and the Admin tile on their
signed-in page stays greyed. Magic-mode deployments have no accounts,
applications or administrators, so the
route does not exist for them at all.

Sensitive actions need the administrator's own second factor. Creating an
account, changing its applications or administrator status, disabling or
enabling it, resetting a password, signing someone else out, changing the
two-factor policy or a per-account requirement, resetting someone's
authenticator, moving someone onto or off a team (alone or in a batch) or
renaming a team, and disabling or enabling an application all require that the acting
administrator has an authenticator and entered its code less than five
minutes ago (a sign-in with the code counts; the Security page's step-up
counts; a recovery-code sign-in does not). When a change is refused for that
reason, a popup asks for the current code alone, carrying only the fields
that change reads. Once the code is accepted nothing has changed yet: a
confirm popup describes the change from the live state and **Confirm**
repeats the request, which passes the CSRF, freshness and (where the store
re-checks it) actor checks again. **Create account** reopens Add user filled
in instead, to be submitted again. A batch whose code expires partway is not
offered for repeating; it reports what was done. That code-only check counts for console changes but is not a password
re-verification, so it does not unlock the Security page (replacing or
removing an authenticator, new recovery codes), which still asks for the
password. A stolen console session is
therefore not enough to lock people out, mint an account or widen what one
can reach (a team decides what is shared with its members in team-synced
applications such as Fleet). Signing yourself out and **Send a new link**
(which emails an account's own address a fresh invite or reset link and
changes no password) are the only console writes that are not gated. On a server without `AUTH_MFA_KEY`
the sensitive actions are only available from the `auth` CLI on the box.
Every gated change repeats the live-session, administrator and fresh
authenticator checks inside the same transaction that makes it, so an
administrator signed out, demoted or past the window while a request is in
flight changes nothing. Freshness is judged when each write runs, so password
hashing, a wait for the database lock or the earlier accounts of a batch
cannot stretch the five minutes. **Create account** creates the account together with its team,
administrator status and applications, or nothing at all. The `auth` CLI on
the box is the operator's path and is not checked this way.

An administrator who has no authenticator yet is pointed at one from the
console itself: their own row's **Settings** opens with **Your authenticator**
and a **Set up** button (it reads **Manage** once they have one), and where the
server has a key the two-factor policy popup offers the same beneath the
sentence that says it cannot be saved without one. Both open the Security page
with a way back, so enrollment ends where it started.

Tabs:

- **Accounts.** Tick accounts and use the bar above the table to change
  several at once: set a team tag, sign them out everywhere, or require (or
  stop requiring) two-factor sign-in; the notice lists what was done and
  what was skipped and why (your own row is never signed out or required
  from the batch). Every password account with status (Active / Disabled / Must
  change password), the Admin badge, its team tag, the applications it may
  sign in to and its live central sessions (the creation date sits in the
  Settings popup beside the email). Each row has two
  buttons: **Access** opens a popup with selectable pills, one per
  application (deselecting one signs them out of it now) and, in its own
  Admin section, an **Auth Admin** pill (the administrator flag; your own and the
  last enabled administrator's are locked), **Settings** opens a popup with the team tag and the account
  actions: Reset password (the current password stops working, they are
  signed out everywhere and emailed a reset link), Sign out everywhere,
  Disable / Enable. Destructive actions
  ask for confirmation inside the popup. **Add user** (top right of the
  table) opens a popup: email, an optional team tag (existing tags are
  suggested), the applications to grant as pills (they are emailed an invite
  link to choose their own password), and an
  Auth Admin pill. Selecting Auth Admin initially selects every application,
  but each application may then be unchecked. When Fleet is selected, its
  hidden permission section configures **Fleet Admin**, Chat Viewer /
  Contributor, and Ops None / Viewer / Contributor. Fleet Admin initially
  selects Chat Contributor and Ops Contributor as its visible effective
  permissions; unchecking it safely defaults to Chat Contributor and Ops None.
  Administrators
  cannot reset, disable or demote themselves from a row (their own row's
  Settings links to the change-password form instead, which signs out every
  other device and every application with a back-channel receiver while this
  browser stays signed in, and its Sign out
  everywhere ends their own session too, returning them to the sign-in page),
  and the
  last enabled administrator can never be demoted or disabled, from the
  console or the CLI. Passwords are managed by administrators: a non-admin has
  no self-service change (the `/change-password` page admits only a forced
  first-login change and administrators); when they need a new one, an
  administrator resets it and they are emailed a link.
- **Team tags** are free text (at most 64 bytes, the same rule as Fleet team
  labels), one per account, for grouping people in the table; they carry no
  permissions in Auth. `auth user team <email> <team|->` sets or clears one
  from the box. With Fleet team sync on (see "Fleet team sync" below), a
  team change here also changes the person's Fleet team, and a Fleet team
  change shows up here.
- **Page controls.** Top right: the theme toggle and an **×** back to your
  apps. Bottom left: **Sign out**. An administrator's own password is changed
  from their own row: Settings → Reset password → Change, which opens the
  change-password form (current password required; every other device and
  every application with a back-channel receiver is signed out, this browser
  stays signed in).

- **One tab per registered application.** Its status with Enable / Disable,
  the registered endpoints, how many accounts have access, **who signs in
  here** (every account that has completed a sign-in to it, with counts and
  the last time) and **pending sign-outs** (back-channel logouts the
  application has not accepted yet; an empty list is healthy, a growing one
  means its receiver is down or misconfigured). Registering applications,
  rotating secrets and setting back-channel URLs stay on the CLI because the
  secret prints once and the CLI validates the URLs.

Temporary passwords set with the CLI do not expire on their own: an account
whose holder never signs in keeps a valid temporary credential until it is
reset or disabled, so check the Accounts tab for long-standing "Invited"
(`auth user create`) and "Reset pending" (`auth user set-password`) rows. An
emailed link expires on its own; Send a new link (or Reset password) replaces
the password and the link.

Every console action is audited on the target account with the acting
administrator in the metadata (`admin.user_created`, `admin.password_reset`,
`admin.sessions_revoked`, `admin.account_disabled` / `_enabled`,
`admin.admin_granted` / `_revoked`, `admin.access_granted` / `_revoked`,
`admin.application_disabled` / `_enabled`, `admin.team_set`); `auth audit list <email>` shows
them, with the administrator in the BY column, next to the `account.*` and
`access.*` rows the store writes itself. `auth user fleet` writes the same
`access.granted` or `access.settings_changed` row a console save does, with
the operator (`cli:<user>`) in the BY column.

## Per-application access (password mode)

An account may sign in to an application only if it has been granted that
application: in the console (Add user / Access) or with
`auth user access <email> <app-id> on|off` (Fleet with its permissions:
`auth user fleet <email> --admin | --chat <role> --ops <role>`). `/authorize` checks the grant
before issuing a code. A person without access who follows a sign-in link
sees Auth's own "No access to <application>" page with a link back to their
apps; a silent check (`prompt=none`) returns `error=access_denied` to the
application, which Fleet shows as its generic "denied" login message.
Every grant or role change updates a durable latest-desired-state delivery for
that application. Removing access does the same with `revoke` and also queues a
back-channel logout, so the local allowlist is disabled and existing sessions
end within seconds. Receivers reject stale versions; Auth retries the latest
state indefinitely until acknowledged. Revocation is non-destructive in the
application: roles, identity, and owned data remain available for a later
re-grant. Disabling an application closes the Auth gate for everyone without
touching the grants.

Upgrading a deployment that predates this: the first start after the update
grants every existing account every registered application, once, so nothing
that worked before stops working. New accounts start with exactly what the
administrator ticks; newly registered applications start with nobody.

## Branding from the client bundle

Auth can wear the client's name, mark and colours instead of the defaults,
driven by the same bundle repository Fleet consumes (`FLEET_CLIENT_CONFIG_DIR`),
so one edit re-brands both. Point `AUTH_CLIENT_CONFIG_DIR` at a checkout of
the bundle (bootstrap asks for a git URL or path and clones URLs to
`/opt/auth-client`, a sibling of `/opt/auth` so the source sync never touches
it; `auth update` fast-forwards a git checkout, validates the result with
`auth-server -check-config` before touching the service, and puts the bundle
back on any failure; the pre-flight also opens the live database read-only
and runs the start-time checks, such as the `AUTH_MFA_KEY` requirement,
against it without migrating it). Auth reads only the `branding:` block of
`manifest.yaml` and ignores every other key, so Fleet's schema can grow
without affecting Auth.

| `branding:` field | What Auth does with it |
|---|---|
| `app_name` | The wordmark above each card and the tab title (a client whose wordmark is set in caps writes `NORTHWIND`). Prose ("Your X sign-in link", "signed out of X", the invite's "You have been invited to Fleet for X") keeps `AUTH_BRAND_NAME`, so set that to the sentence form (`Northwind`). |
| `login_title`, `login_tagline` | The login card's heading and intro line. Absent: "Sign in" and the mode-specific hint. |
| `logo` | Bundle-relative mark, shown above the wordmark and used as the favicon, served at `/brand/logo` (pages link `/brand/logo?v=<content hash>`, cached for a year; the bare URL revalidates). Fleet's path rules (relative, no `..`, must resolve inside the bundle after symlinks, regular file, `.svg .png .webp .jpg .jpeg .ico`) plus a 512 KB cap (Fleet allows 2 MB). The bytes are read once at startup and served from memory. |
| `colors.dark`, `colors.light` | `primary`, `primary_hover`, `on_primary`, `secondary`, `accent`, `background`, `surface_1`, `surface_2`, `text_primary`, `text_secondary`, `text_muted`, `border`, `border_strong`, `overlay_soft` (neutral chips) and `overlay_strong` (dialog backdrop) map onto Flag's tokens; the page and card gradients are re-derived with Fleet's own formulas from `primary`, `primary_hover`, `secondary`, `background`, `surface_1` and `surface_2`, so the sign-in page paints the same background as Fleet's. Values must be hex or `rgb()`/`rgba()`/`hsl()`/`hsla()` (Fleet's grammar); anything else, and any token Auth has no surface for (`text_disabled`, rail tokens), is dropped and that one token keeps its default. A partial palette still gets brand gradients (missing inputs come from Auth's defaults); the `color-mix()` ones are guarded by `@supports`. Button fills change only when a theme sets a fill input (`primary`, `primary_hover`, `secondary` or `on_primary`). Both themes then get explicit button values: the stops (the bundle's `primary`→`primary_hover`, or Flag's own stops with the bundle's `secondary`) move toward black or white, whichever suits the label, until every point of the gradient, sampled densely, and of its hover (10 points further) holds 4.5:1 against `on_primary`. A label that cannot be measured falls back to white, and colours that still cannot pass keep Flag's measured fill. Light and dark are independent. Error colours are not themable. |
| `share_*`, everything else | Ignored. Email bodies stay generic on purpose. |

Unset `AUTH_CLIENT_CONFIG_DIR` keeps the default look. A configured directory
that is missing, unreadable or unparseable, or a declared logo that fails
validation, stops the server at startup (a client's auth host must not
silently ship the default look because of a typo). Individual bad colour
values are dropped, not fatal. Everything, the logo bytes included, is read
once at startup: `auth update` (which fast-forwards a git bundle and restarts
when it changed) or `auth restart` after editing a local bundle. `auth-server
-check-config -env /opt/auth/.env.local` validates configuration and bundle
without starting the service. The clone uses the box's git credential store,
so the token stored for the auth repository must also cover the bundle
repository (a read-only fine-grained token or a deploy key); never put a token
in the bundle URL, bootstrap refuses it. The bundle holds no secrets. When
that token is rotated, replace it in `/root/.git-credentials` on the auth
host; until then `auth update` reports that the bundle did not fast-forward
and keeps serving the last checkout, so branding is stale but sign-in is
unaffected. The bundle must live outside `/opt/auth` (bootstrap and update
refuse a path inside it), which holds only the installation. Git is on the box
for this bundle alone; without a git bundle it is not needed.

## Domain management (magic mode only)

The domain allowlist controls which email domains can request a
magic link. Empty allowlist = open enrollment; populated = only
the listed domains.

```bash
auth domain add clientco.com              # onboard a new agency
auth domain add another-client.com
auth domain list                           # show current allowlist
auth domain del clientco.com               # remove (existing sessions are kept)
```

Runtime additions take effect immediately — **no restart needed**.
The DB is the source of truth at runtime; `AUTH_ALLOWED_DOMAINS` in
`.env.local` is only consulted as a one-shot seed at first startup
(to support kickstart/Ansible flows).

> No-leak design: requests from non-allowlisted domains receive the
> SAME "check your inbox" response as legitimate requests — and that page
> hedges ("if this address has an account…") rather than claiming a link
> was sent. The allowlist is not an enumeration oracle.

## User management (magic mode)

You don't provision users in advance — anyone with an email at an
allowlisted domain can request a link and log in. The `users` table
is an **audit log**, not a credential store:

```bash
auth user list           # who has logged in, when, how often
auth user del alice@x    # remove from the audit log (doesn't block future logins)
```

To actually block a user, take their domain off the allowlist (which
locks everyone on that domain) or, if you need per-user blocking,
add it as a feature — current behavior is "domain-grain only" by
design.

## Service control

```bash
auth start             # systemctl start auth.target
auth stop              # systemctl stop auth-server.service
auth restart           # pick up new .env.local
auth status            # systemctl status auth-server
auth logs              # journalctl -fu auth-server
auth logs -n 200       # last 200 lines, then exit
auth logs --since '1 hour ago'   # any journalctl flag works
```

## Backups

`auth backup` runs SQLite's online-backup command (`.backup`),
producing a consistent snapshot WHILE the server is running:

```bash
auth backup                         # writes /opt/auth/data/backups/auth-YYYY-MM-DD-HHMMSS.db
auth backup /mnt/nas/auth-backups   # explicit destination
```

To automate via cron:

```bash
sudo tee /etc/cron.daily/auth-backup >/dev/null <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
/usr/local/bin/auth backup /opt/auth/data/backups >/dev/null
find /opt/auth/data/backups -name 'auth-*.db' -mtime +30 -delete
EOF
sudo chmod +x /etc/cron.daily/auth-backup
```

### Restore

```bash
auth stop
# Drop the write-ahead log and shared-memory files of the database being
# replaced: left in place, SQLite would replay the old WAL over the restored
# snapshot at the next open.
sudo rm -f /opt/auth/data/state.db-wal /opt/auth/data/state.db-shm
sudo cp /opt/auth/data/backups/auth-2026-04-01-120000.db /opt/auth/data/state.db
sudo chown auth:auth /opt/auth/data/state.db
auth start
```

`auth backup` snapshots only the database. Keep a root-only copy of
`/opt/auth/.env.local` as well (it holds the signing seed and `AUTH_MFA_KEY`;
a database restored without the matching `AUTH_MFA_KEY` cannot decrypt any
enrolled authenticator).

> In legacy magic-link mode, restoring an old DB does not invalidate the
> Ed25519-signed cookies already in browsers. In password mode, the database
> owns credential and revocation state: restoring a snapshot can resurrect a
> session that was revoked after that snapshot. After a password-mode restore,
> revoke the affected accounts' sessions with
> `auth user revoke-sessions <email>` (or invalidate every row in
> `auth_sessions`) before reopening access.

### Password mode: password policy

Passwords must be 12 to 128 characters of any Unicode text; there are no
upper/lower/digit rules, so passphrases with spaces work. Auth refuses
predictable choices instead: a blocklist of common passwords and base words
matched with digits and punctuation stripped (`Password2026!`, `p@ssw0rd!!`,
`Welcome123456` all fail), passwords with no letters or only one or two
distinct characters, and anything built from the user's email address, the
brand name, this hostname, or the words in `AUTH_PASSWORD_BLOCKED_TERMS`
(set it to the client's names, e.g. `"Northwind,NWT"`). A password may contain
such a word only if it keeps at least eight characters of its own beyond it.
The same rules apply to `auth user create` and `auth user set-password`,
which read those settings from `.env.local` through the `auth` wrapper.

### Password mode: client IP and audit retention

The login rate limiter and the audit log key on the client IP as seen by
auth-server, which takes the **last** `X-Forwarded-For` hop when the peer is
loopback (Caddy). An IPv6 client counts as its /64 network (one subscriber is
normally given a whole /64, so rotating addresses inside it gets no fresh
budget); an IPv4 address counts on its own. That is correct for the documented layout: Caddy on the
same box, terminating TLS, one hop. If a client fronts the auth hostname
with a proxying CDN (Cloudflare "orange cloud"), the last hop becomes the
CDN edge and every visitor shares one rate bucket. Before enabling that,
configure the proxy to validate the CDN source and normalize the forwarded
address. Auth reads only the last `X-Forwarded-For` value; it does not read
`CF-Connecting-IP`. Configuring `trusted_proxies` alone does not ensure that
Auth receives the real client in that final position. The loopback proxy must
set that value to the verified client address, never to an untrusted header
supplied by a direct visitor. Before deployment, verify with `auth audit list`
that failed logins from two different networks show different sources, and
that a visitor cannot change their source by supplying forwarding headers.
DNS-only Cloudflare needs no change.

Password-mode audit events (`auth audit list`) are kept for
`AUTH_AUDIT_RETENTION_DAYS` (default 90; `0` keeps them forever). The sweeper
deletes older rows alongside expired sessions and login attempts. Rows store
an HMAC of the client IP under a key derived from `AUTH_SIGNING_KEY`, so
rotating the signing key also changes every stored source and rate-limit
key; in-flight lockouts reset at rotation.

## Upgrading

### Signed releases

Every commit on `main` that passes the full CI gate is tagged `vYYYY.MM.DD.N`
by `.github/workflows/release.yml`, compiled as static `linux/amd64` and
`linux/arm64` binaries (`CGO_ENABLED=0`), and signed with keyless Sigstore OIDC
(`cosign sign-blob --bundle`). Boxes install these releases and nothing else;
`--from-source` and `auth rebuild` no longer exist.

The repository is public, so the installer, `sudo auth bootstrap` and
`auth update` read the newest release from
`https://api.github.com/repos/ElcanoTek/auth/releases` and download its files
over HTTPS without a token or ssh key. Before anything is used they check that:

1. the `cosign` they run is the build pinned by SHA-256 in `cosign.lock`;
2. `SHA256SUMS` is signed by this repository's release workflow on `main`;
3. `release.json` matches `SHA256SUMS`, names the requested tag, and agrees
   with it on both binaries;
4. `auth-server` and `auth-admin` match those digests, and each carries its
   own valid signature by the same workflow.

A failure of any check stops the run with the box unchanged; there is no
unverified fallback. If the box shares an address that exhausts GitHub's
anonymous API limit, set `GITHUB_TOKEN` (or `GH_TOKEN`) for the command: it is
sent to `api.github.com` only, never on a command line and never to the hosts
the files come from. `--tag` avoids the API altogether.

The `go` line in `go.mod` names the exact Go patch release CI builds with.
That line is where standard-library security fixes land: when govulncheck
reports advisories fixed in a newer Go patch, bump it, run the checks, merge,
and the next signed release carries it.

### Updating a box

```bash
sudo auth update
```

That runs `/usr/local/lib/auth/update.sh`, which:

1. Takes an exclusive lock so two updates can't run at once, finds the latest
   published release (or takes `--tag vYYYY.MM.DD.N`), refuses one older than
   the deployed release (`/opt/auth/release.json`) unless `--allow-downgrade`
   is given, and asks for confirmation.
2. Downloads and verifies the release in a private staging directory, has the
   verified `auth-admin` write its operator files there, and validates the live
   `.env.local` with the new binary's `-check-config` — if any of that fails,
   the running install is untouched.
3. Snapshots the database, the live binaries, `release.json`, the systemd
   units and the operator files, then stops the service briefly, swaps the new
   release in, and restarts.
4. Health-checks `/healthz`. **If the new release fails to start or come up
   healthy, it automatically rolls back** — restoring everything it
   snapshotted except the database, and leaving the service healthy on the old
   version. The journalctl pointer it prints is for *investigating* the
   bad release, not manual recovery. (Only if the rollback _itself_ also
   fails `/healthz` does it stop and ask for manual recovery.)
5. Re-installs the login banner (`/etc/motd`) when it differs, and removes the
   source copy that older versions kept under `/opt/auth`.

When the newest release is already deployed, `auth update` checks both
binaries against `release.json` (and reinstalls them if they differ), then puts
the operator files and the banner back to that release's own.

Your `.env.local`, the SQLite file, and the domain allowlist all
live outside the paths `update.sh` replaces.

### First update of a box with a source checkout

Boxes installed before binary-only releases have a git checkout at
`/opt/auth-src` and a copy of the source in `/opt/auth`. Update them the usual
way, once:

```bash
sudo auth update
sudo auth doctor                  # release, cosign-lock and binary-only checks
sudo rm -rf /opt/auth-src         # nothing uses it any more
```

The installed (old) script verifies the release and moves `/opt/auth-src` to
its tag as it always did, then hands over to the new script there, which
installs `/usr/local/lib/auth/` and removes the source copy and Go caches once
the new release is healthy. `auth doctor` reminds you while `/opt/auth-src`
still exists. If that box has Go only for `--from-source`, remove it too.

If this first run fails after the hand-over, the old release is running again
but the old script would now report "nothing to update". Retry with the command
the run prints:

```bash
sudo bash /opt/auth-src/scripts/update.sh
```

> **A box from before the root-owned layout (2026-09)**, where the service user
> owned `/opt/auth`: do not start this update with the installed `auth` wrapper,
> because the service user could have written it. Run the new script from the
> root-owned checkout instead; it migrates the ownership (and re-clones a client
> bundle the service user could write) in the same run:
>
> ```bash
> # the checkout, everything in it and every directory above it must be
> # root's, unwritable by others, with no symlinks
> stat -c '%U %a %n' / /opt /opt/auth-src                              # root, 755 (or stricter)
> sudo find /opt/auth-src \( ! -user root -o -perm /022 -o -type l \) | head   # must print nothing
> cd /opt/auth-src && sudo git -c core.hooksPath=/dev/null pull --ff-only
> sudo bash scripts/update.sh
> sudo auth env check                               # reports the layout
> ```
>
> If either check shows anything else, fix it first (`sudo chown -R root:root
> /opt/auth-src && sudo chmod -R go-w /opt/auth-src`, remove any symlink).

### Reinstalling the operator files

If `/usr/local/bin/auth` or `/usr/local/lib/auth/` is damaged or missing, the
installed `auth-admin` still carries both:

```bash
sudo /opt/auth/bin/auth-admin extract-deploy /root/auth-files
sudo bash /root/auth-files/update.sh
sudo rm -r /root/auth-files
```

### Non-interactive update

Skip the confirm prompt with `AUTH_UPDATE_YES=1` (or `--yes`):

```bash
sudo env AUTH_UPDATE_YES=1 auth update
```

The wrapper forwards only known update control flags (`AUTH_UPDATE_YES`,
`AUTH_UPDATE_TAG`, `AUTH_UPDATE_ALLOW_DOWNGRADE`, and the optional
`GITHUB_TOKEN`/`GH_TOKEN`) across its internal `sudo` boundary; it
deliberately does not preserve arbitrary caller environment variables.

### Rolling back

If a bad update slipped through, roll back to the previous signed release tag:

```bash
sudo auth update --tag vYYYY.MM.DD.N --allow-downgrade
```

GitHub retains the newest 20 published release objects, while each host keeps
its 5 newest verified releases under `/var/cache/auth-release/releases`, so
rolling back to the host's previous release works even after GitHub prunes it.
The kept copy is verified again before it is installed. A release that is in
neither place cannot be installed: revert the change on `main` and let CI
publish a new release.

Rolling back to a release from before binary-only installs replaces the two
binaries only: the operator files and systemd units stay as they are, so
`auth update` keeps working.

> **Don't run a plain `auth update` after a manual rollback** — it would
> advance to the latest published release again.

`update.sh` prints the roll-back command, naming the previous release, in its
final status card.

> **Administrators on email codes.** Releases before administrator email
> two-factor ignore an administrator's email factor yet still see it as the
> active one: under the Optional policy such an administrator signs in with
> the password alone, and under Required for administrators they are sent
> to set up an authenticator app that the older release then refuses to
> save, so they cannot sign in. Before rolling back past that release, have
> each administrator on email codes switch to an authenticator app from
> Security, or reset their two-factor (console, or `auth user mfa-reset
> <email> --reason "..."`) so the older release enrolls them afresh.

### Database migrations

The base schema is applied at startup via `CREATE TABLE IF NOT EXISTS`
(the `schema` constant in `internal/store/store.go`). That constant is
re-executed on **every** boot, so it must stay idempotent — keep it to
`CREATE TABLE/INDEX IF NOT EXISTS` and **never** put an `ALTER` in it (a
re-run `ALTER` would fail and crash startup).

Add a column later via a **guarded** migration in `migrate()` that runs at
most once. `created_at` on `magic_links` is the worked example:

```go
if !s.hasColumn(ctx, "magic_links", "created_at") {
    s.db.ExecContext(ctx,
        `ALTER TABLE magic_links ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0`)
}
```

Two things to get right:

- **SQLite has no `ALTER TABLE … IF NOT EXISTS`** (in any position — it's a
  syntax error). The `hasColumn` check (a `PRAGMA table_info` lookup) is what
  makes the `ALTER` idempotent.
- **An index on the new column must live OUTSIDE the `schema` constant** and
  run *after* the `ALTER` (see `createdAtIndexes`) — otherwise it references a
  column that doesn't exist yet on an un-migrated DB and fails.

Versioned changes use the `schema_migrations` table and `hasMigration` helper
in `internal/store/store.go`. Follow the existing migration pattern and record
the marker only after the migration succeeds; do not introduce a separate
`PRAGMA user_version` version counter.

### Abuse limits on POST /magic

`/magic` is rate-limited so it can't be used to flood an inbox, burn the
SendGrid quota, or let one client spend everyone's budget. Three caps over
fixed rolling windows; on a hit the user gets the same "check your inbox" page
(no enumeration leak) and the journal logs `magic rate limit hit (...)`:

- `AUTH_MAGIC_RATE_PER_IP` — max `/magic` requests per client address per
  **15 min** (default `30`). Checked first, before the domain allowlist, so
  every request counts, including ones for a disallowed domain. The client
  address is Caddy's forwarded address (the last `X-Forwarded-For` hop, trusted
  only from loopback) and is stored only as a keyed hash. An IPv6 client
  counts as its /64 network (one subscriber is normally given a whole /64), so
  rotating addresses inside it does not reset this or any other per-address
  limit; an IPv4 address counts on its own.
- `AUTH_MAGIC_RATE_PER_EMAIL` — max links per email per **15 min** (default `10`).
- `AUTH_MAGIC_GLOBAL_LIMIT` — max links across all emails per **60 min** (default `500`).

The windows are fixed; only the caps are configurable. Set any of them to `0`
to disable that limit; leave them unset to get the defaults. Behind a shared
office NAT, raise `AUTH_MAGIC_RATE_PER_IP` rather than disabling it.

The address typed into the form is reduced to one canonical form (lowercase,
a bare `local@domain`, no display name, angle brackets, quotes, comments or
second `@`/recipient) before anything else; the allowlist check, the rate
limits, the signed link and the mail driver all use that same string, and the
SendGrid and SMTP drivers refuse any recipient that is not in that form.

### Sign-in codes (POST /magic/code)

Every magic-link email also carries a six-digit code. It signs in only the
browser that requested it: `/magic` sets a `__Host-auth_magic_tx` cookie
(HttpOnly, `SameSite=Lax`, `Max-Age` equal to the link TTL, never a session
cookie), and the code typed on the "check your inbox" page is checked against
that browser's pending link. This is what makes sign-in work from an iPhone
or iPad Home Screen web app, whose cookies are separate from Safari's: the
link opens in Safari, the code is typed in the app. Link and code share the
link's single-use nonce, and requesting a new link retires the old code.

iOS may close the app while the person is in Mail; reopening it starts from
the app's start page, which sends it back to Auth's sign-in page rather than
to "check your inbox". So the sign-in page also shows an "Already have a
code?" form whenever the browser holds a transaction cookie. It decides on the
cookie's presence alone, never a database lookup, so a decoy cookie shows the
same page. `return_to` rides through "check your inbox" and failed code
attempts (re-validated each time), so "try again" goes back to the app that
started the sign-in.

The limits are fixed constants, not settings:

- 5 wrong codes kill that code. Its link still works.
- 10 wrong codes per mailbox (sub-addresses folded) per rolling 24 hours close
  code entry for that mailbox. Links still work. Successes never reset the
  count.

Every failure shows the same message, whatever the reason (wrong, expired,
used, locked, over the daily count, or a decoy cookie from the no-leak path),
so code entry reveals no more than `/magic` itself. The journal logs
`magic code daily limit hit: tenant=<domain>` when a mailbox's count runs out.
The code is stored only as an HMAC under a key derived from
`AUTH_SIGNING_KEY`, and neither the code nor the cookie value is logged. The
`stdout` email driver prints the whole email, code included, which is one
more reason it is development-only.

### Graceful shutdown

On `auth restart`/stop (SIGTERM), the server drains in-flight magic-link email
sends before exiting, so a `/magic` request caught mid-send isn't dropped. This
is **bounded**: a stuck SMTP relay can delay shutdown by up to ~15s (the send
drain shares one 15s budget with HTTP-request draining), after which any
still-pending send is abandoned. So `auth restart` is normally instant but can
pause briefly under a slow mail provider.

## TLS / reverse proxy

The normal case: your box has a public IP, a DNS A record points at
it, you ran `bootstrap.sh` and said yes to "Set up Caddy with Let's
Encrypt?". You're done. Caddy fetches a cert in 15-30s and
auto-renews forever.

Corner cases:

- **Behind NAT or a firewall.** Let's Encrypt's HTTP-01 challenge needs
  port 80 reachable from the internet. Forward 80 and 443 to the box, or use
  the DNS-01 challenge with a Caddy build that includes your DNS provider's
  module.
- **Internal-only host.** Use `tls internal` in the site block: Caddy issues
  a certificate from its own local CA. Install that CA on the machines that
  will reach the host, or accept the browser warning.
- **Certificate never arrives.** `journalctl -u caddy -n 100` shows the ACME
  error; the usual causes are an A record that does not yet point at this
  box, port 80 blocked, or a rate limit after repeated failed attempts.

### Coexisting with other services

The Caddyfile this bootstrap installs at `/etc/caddy/Caddyfile`
contains ONLY the `auth.example.com` block plus a global options block
(the ACME `email`, and `servers { protocols h1 h2 }` so Caddy does not
advertise HTTP/3 on UDP 443, which the firewall keeps closed; `auth doctor`
warns when that line is missing). If another service
already has a Caddyfile on the same host, two flavors of handling:

**Option A — separate hosts (recommended).** auth and other services
live on different domains/subdomains. Caddy allows multiple top-level
blocks; concatenate them:

```caddy
{ ... }                       # ONE global options block, first in the file
auth.example.com { ... }      # block from /usr/local/lib/auth/deploy/Caddyfile
app.example.com { ... }       # block from the other service's Caddyfile
```

**Option B — same host shared box.** auth + another service on `/auth`-prefixed
paths of the same host. We don't currently support this without a
small code change to `internal/httpapi/server.go` to mount routes at
a path prefix; file an issue if you need it.

## Handing the public key to a verifier

When you wire up a verifying service you need the current
`AUTH_SIGNING_PUBKEY`. To print it without rotating anything:

```bash
auth pubkey                       # AUTH_SIGNING_PUBKEY=... for the live signing key
```

It derives the public half from the running `AUTH_SIGNING_KEY` (in
`.env.local`), so it always matches what's in production — handy when the
bootstrap output is long gone. Safe to display/copy: the public key can
verify cookies but never mint them.

## Rotating secrets

**Password mode:** follow the overlapping signing-key/JWKS procedure in
[Password-mode application setup](#password-mode-application-setup).
Rotating the signing key does not revoke opaque, server-side password sessions.
Use explicit session-revocation controls when sign-out is required. MFA
encryption keys have their own rotation procedure in the two-factor section.

**Legacy magic-link mode:** the shared signed-cookie rotation procedure below
invalidates existing cookies and requires updating static public-key consumers.

```bash
# Rotate the signing keypair — invalidates EVERY active session across
# EVERY service that verifies this cookie. Generate a fresh keypair:
auth keygen                       # prints AUTH_SIGNING_KEY + AUTH_SIGNING_PUBKEY
# Put the new private seed on the auth host. Edit the file rather than
# passing the seed on a command line: argv is visible to every process on
# the box and lands in the shell history.
sudo auth env edit                # set AUTH_SIGNING_KEY="<new seed>"
auth restart
# Then update AUTH_SIGNING_PUBKEY on EVERY verifying service
# to the new public key and restart each. Until you do, those services
# reject all cookies (they verify against the old public key).

# Rotate the SendGrid API key (after issuing a new key in the SendGrid console)
sudo auth env edit                # set SENDGRID_API_KEY="SG.new_key_here"
auth restart
```

Rotating `AUTH_SIGNING_KEY` logs every user out of every service. Because
verification is asymmetric, a rotation is a **two-step** change: new private
seed on auth, new public key on every verifier. Sequence it so the pubkey
lands on verifiers right after auth restarts to minimize the rejection
window. Use it after a suspected compromise; don't run it on a routine
schedule (the per-user friction outweighs the security gain for an
internal-tool threat model). Note: a leaked **public** key is harmless and
needs no rotation — only the private seed matters.

## Troubleshooting

### auth-server won't start

```bash
auth status
auth logs
```

Common causes: missing or malformed `AUTH_SIGNING_KEY` (must be a base64
Ed25519 seed — regenerate with `auth keygen`), port 9000 already in use
(`ss -tlnp | grep 9000`), or a corrupt `.env.local` after a hand edit
(run `auth env check`).

### Magic-link button gives "Something went wrong"

This is a **synchronous** failure that happens *before* the email is queued —
a malformed email, a domain-allowlist DB error, or a token-signing failure.
It is **not** a SendGrid problem: the email is sent asynchronously, after the
user already sees the "check your inbox" page, so a delivery failure can never
produce this banner. Check the journal for the failing step:

```bash
auth logs -n 50
```

Look for `domain check:`, `issue magic:`, or `sign magic:` lines.

### "Check your inbox" appears, but no email arrives

*This* is the SendGrid / SMTP symptom — the async send failed after the page
rendered. Check the journal:

```bash
auth logs -n 50
```

You'll see lines like (the recipient is logged by domain only, not the full
address):

- `send magic email failed (tenant=example.com): sendgrid 401: invalid auth`
  — rotate the API key or check that the verified sender matches
  `AUTH_EMAIL_FROM`.
- `send magic email failed (tenant=example.com): sendgrid 403: forbidden`
  — verified-sender mismatch; the address in `AUTH_EMAIL_FROM` must match a
  Single Sender or Domain Authentication entry in your SendGrid account.

### User clicks the link → "Invalid sign-in link"

- The link is past its 15-minute TTL.
- It was already used (single-use enforcement).
- `AUTH_SIGNING_KEY` was rotated between issuance and click.

In every case, the fix is "request a new link".

### Sign-in code says "That code didn't work"

The message is deliberately the same for every cause:

- The person typed it in a different browser or app from the one that asked
  for it. On an iPhone, a Home Screen web app and Safari are different
  browsers. The code works only where "Send link" was pressed.
- A newer link was requested since (only the newest code works), or the link
  in the same email was already used.
- The code is past the link TTL, or took 5 wrong tries.
- The mailbox hit 10 wrong codes in 24 hours. Look for
  `magic code daily limit hit: tenant=…` in `auth logs`. The link in the email
  still works.

The fix is again "request a new link", or open the link on the same device.

### User logs in, gets redirected, but the downstream service still says "not signed in"

The cookie isn't reaching the downstream service. Three things to
check:

1. **Cookie domain.** Run `auth env show | grep COOKIE_DOMAIN`. The
   value must be the parent of every host you want to share the cookie
   with. For `auth.example.com` + `app.example.com`, set
   `example.com` (not `auth.example.com`).
2. **`Secure` flag.** If `AUTH_COOKIE_SECURE="true"` (the default),
   the cookie only rides on HTTPS. A downstream service running on
   plain HTTP won't see it. Loopback development may explicitly set
   `AUTH_ALLOW_INSECURE_DEV="true"` and `AUTH_COOKIE_SECURE="false"`;
   the server rejects that override for public hostnames and issuers.
3. **Caddy on the downstream side.** Confirm its `forward_auth` block
   is pointing at `https://auth.example.com/verify` and is doing
   `copy_headers X-User-Email X-User-Tenant`. See
   [docs/INTEGRATION.md](INTEGRATION.md) for the exact snippet.
4. **Native verifiers (Pattern B).** A service that verifies the cookie
   itself needs `AUTH_SIGNING_PUBKEY` set to the auth host's
   current public key. If it's unset, malformed, or stale after a key
   rotation, that service rejects every cookie and bounces to login.
   Reprint the current public key with `auth pubkey` and update the
   verifier (it derives from the live signing key, so it always matches).

### /verify returns 200 but the upstream app still shows "anonymous"

The upstream app isn't reading `X-User-Email` from the request
headers. The trust model: Caddy sets that header, the app is on
loopback (so nothing else can), and the app reads it as
authoritative identity. Make sure your app code reads
`r.Header.Get("X-User-Email")` (Go) / `request.headers.get("x-user-email")`
(Next.js) / equivalent.

### Caddy won't fetch a cert

`journalctl -u caddy -n 100` shows the ACME error. For internal-only hosts, switch to `tls internal`.

## Uninstall

```bash
sudo systemctl disable --now auth.target auth-server.service 2>/dev/null || true
sudo rm /etc/systemd/system/{auth-server.service,auth.target}
sudo rm -rf /usr/local/bin/auth /usr/local/lib/auth /var/cache/auth-release
sudo systemctl daemon-reload
sudo userdel -r auth 2>/dev/null || true
sudo rm -rf /opt/auth
```

If you also want to remove the Caddy block for `auth.example.com`,
edit `/etc/caddy/Caddyfile` and reload caddy. (We don't auto-remove
because Caddyfiles often contain other services we shouldn't touch.)
