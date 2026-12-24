# Contributing to auth

Thanks for helping improve auth. Bug fixes, tests, documentation, and focused
features are welcome.

## Prerequisites

- Go at the version declared in [`go.mod`](go.mod).
- Bash and standard Unix tools for the smoke and deployment-script tests.
- `golangci-lint` v2.14.0; `make lint` downloads the pinned version through Go
  when it is not already cached.

No email provider, external identity service, or production credential is
needed for development. The smoke tests use throwaway SQLite databases,
synthetic credentials, and the `stdout` email driver.

## Build and test

```bash
make build      # auth-server + auth-admin in ./bin
make test       # Go tests + operator CLI, doctor and SSH shell tests
make lint       # stack-check + gofmt -s check + golangci-lint
make check      # lint + vet + build + test
make stack-check # Elcano frontend standard + vendored Flag drift (offline)
make smoke      # real end-to-end magic-link and password flows
```

Run `make check` before opening a pull request. Changes to authentication,
session, provisioning, or deployment behavior should also pass `make smoke`.
UI changes follow the Elcano frontend standard described in
[`AGENTS.md`](AGENTS.md): styles read Flag tokens, nothing is inline, and the
vendored Flag files under `internal/httpapi/static/flag/` are updated only with
`scripts/flag-sync.sh sync`.

CI additionally runs gitleaks over the tree and full history,
`go mod verify`, `go test -race`, govulncheck, ShellCheck over the install and
operator scripts, and `scripts/test/install_test.sh` as root.
`scripts/test/layout_test.sh` exercises the installed layout, updates and
rollbacks end to end and is run manually with `sudo` (or as root in a
disposable Fedora container with Go).

Files a production box needs (`deploy/`, the operator scripts, `scripts/lib/`)
are embedded in `auth-admin` by [`boxfiles.go`](boxfiles.go); a new one must
match its `go:embed` list. After changing `scripts/lib/release.sh` or
`scripts/cosign.lock`, copy the change into [`install.sh`](install.sh), which
carries both; `install_test.sh` fails while they differ.

## Interface translations

English source messages live next to the UI; translations are embedded from
`internal/httpapi/locales/{es,pt,de,fr,it,hi,bn,uk,zh,ja,ko,ru,ar,he,pl,nl,tr}.json`. Use `tr` in templates
and `translate` for Go presentation messages. Keep a whole sentence together,
use numbered `{0}` placeholders, and provide singular and plural sentences where
the count changes the wording. Never translate user data, protocol values or
credentials. Portuguese uses European terminology, including *utilizador*,
*ficheiro*, *equipa* and *Definições*.

`go test ./internal/httpapi` checks static message coverage, placeholders, locale
precedence, and sign-in/MFA/OIDC behavior. If Node is installed, it also runs the
plain JavaScript preference tests; they can be run separately with
`node --test scripts/test/language_test.cjs`. Node is only a development tool.
Review changed screens in all three languages, both themes and mobile/desktop
sizes. The authenticator guide's `static/help/es/` and `static/help/pt/` pictures
must use translated UI, a placeholder setup key, and a QR containing example
text only, as described in `AGENTS.md`.

## Repository map

```text
cmd/                 server and operator CLI entrypoints
internal/config/     environment loading and startup validation
internal/httpapi/    HTTP routes; embedded UI: templates/ (pages), static/
                     (auth.css, admin.js, vendored Flag files in flag/)
internal/store/      SQLite state and migrations
internal/token/      signed magic, identity, access, and logout tokens
internal/password/   password policy and Argon2id hashing
internal/mfa/        TOTP, recovery codes, and secret sealing
internal/mfa/qr/     in-process QR encoder for enrollment (MIT, see LICENSE)
internal/backchannel/ and internal/provisioning/
                     durable signed logout and access delivery to apps
deploy/              systemd, Caddy, and the installed auth wrapper
scripts/             bootstrap, update, doctor, smoke tests, and the shared
                     flag-sync.sh / stack-check.sh
docs/                design, deployment, and integration guides
```

Start with [`README.md`](README.md), then use
[`docs/AUTH_V2_IMPLEMENTATION.md`](docs/AUTH_V2_IMPLEMENTATION.md) for the
password-mode design and security invariants.

## Pull requests

- Branch from the latest `main` and keep the change focused.
- Explain what changed, why, and exactly what you ran to verify it.
- Add behavior-focused tests for security or authentication changes.
- Keep examples generic. Never copy a real hostname, account, database, client
  bundle, or credential into a fixture, screenshot, issue, or test log.
- Update the canonical document when behavior changes; avoid duplicating a
  procedure across the README and runbooks.

Report vulnerabilities privately as described in [`SECURITY.md`](SECURITY.md).

## License

By contributing, you agree that your contributions are licensed under the
[MIT License](LICENSE).
