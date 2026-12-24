#!/usr/bin/env bash
# scripts/test/layout_test.sh — end-to-end test of the install layout.
#
# Runs the real update.sh and bootstrap.sh against a throwaway system user
# and temporary directories, with systemctl replaced by a stub that starts
# the installed auth-server as that user. The releases are built here, signed
# for a stand-in cosign and served from a file:// mirror; from there on the
# scripts see what a production box sees: go, node and npm fail when called,
# and so does git for anything but the client bundle.
#
# Covered: an install made under the old service-owned layout (with planted
# files, a symlinked env file and a bundle carrying a git hook), the hand-over
# from the last update.sh that used a source checkout, idempotent re-runs,
# downgrades, rollback of every file after a failed start or swap, fresh
# installs and re-runs of bootstrap.sh, the CLI wrapper running auth-admin and
# sqlite3 as the service user, and env-file readability.
#
# Needs root, go, git, sqlite3, runuser, curl and network for the first
# module download. Nothing outside the temporary directory is changed except
# the throwaway user (removed at exit; KEEP=1 keeps everything).
#
#   sudo bash scripts/test/layout_test.sh

# The A && B || C form and subshell-scoped variables are the harness idiom.
# shellcheck disable=SC2015,SC2030,SC2031,SC2034,SC2012,SC2269,SC2016,SC1091
set -euo pipefail

[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
for c in go sqlite3 runuser curl git; do command -v "$c" >/dev/null || { echo "need $c" >&2; exit 1; }; done

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
# Not under /tmp: layout_require_trusted refuses world-writable ancestors,
# as it should for a real install source. /var/lib is root's and traversable
# by the service user (it must reach its data directory).
T="$(mktemp -d /var/lib/auth-layout-test.XXXXXX)"
chmod 0755 "$T"
export APP_USER="${APP_USER:-authlt}"
PORT="${PORT:-9871}"
pass=0; fail=0

red=$'\033[0;31m'; green=$'\033[0;32m'; reset=$'\033[0m'
ok()   { pass=$((pass+1)); printf '%s✓%s %s\n' "$green" "$reset" "$*"; }
bad()  { fail=$((fail+1)); printf '%s✗%s %s\n' "$red" "$reset" "$*"; }
check(){ if "$@" >/dev/null 2>&1; then ok "$*"; else bad "$*"; fi; }
section(){ printf '\n== %s\n' "$*"; }

cleanup() {
  pkill -u "$APP_USER" -f "$T/" 2>/dev/null || true
  [[ -f "$T/pid" ]] && kill "$(cat "$T/pid")" 2>/dev/null || true
  if [[ "${KEEP:-0}" != "1" ]]; then
    rm -rf "$T"
    [[ "${CREATED_USER:-0}" == "1" ]] && userdel "$APP_USER" 2>/dev/null || true
  else
    echo "kept: $T"
  fi
}
trap cleanup EXIT

CREATED_USER=0
if ! id -u "$APP_USER" >/dev/null 2>&1; then
  useradd --system --shell /usr/sbin/nologin --home-dir /nonexistent --no-create-home "$APP_USER"
  CREATED_USER=1
fi

# ── fixture paths ─────────────────────────────────────────────────────
SRC="$T/src"; APP="$T/app"; SYSTEMD="$T/systemd"; BIN="$T/prefix/bin"; LIBD="$T/prefix/lib/auth"; CACHE="$T/cache"; HOMEDIR="$T/home"
mkdir -p "$SYSTEMD" "$BIN" "$HOMEDIR" "$T/stub" "$SRC"
# The working tree, uncommitted work included.
( cd "$REPO" && git -c safe.directory="$REPO" ls-files -z --cached --others --exclude-standard \
  | while IFS= read -r -d '' f; do [[ -e "$f" ]] && printf '%s\0' "$f"; done | tar --null -T - -cf - ) | tar -C "$SRC" --no-same-owner -xf -
chown -R root:root "$SRC"; chmod -R go-w "$SRC"
arch="$(uname -m)"; [[ "$arch" == "x86_64" ]] && arch="amd64" || arch="arm64"

# ── releases, served from a file:// mirror ────────────────────────────
MIRROR="$T/releases"
cat > "$T/fake-cosign" <<'COSIGN'
#!/usr/bin/env bash
set -euo pipefail
bundle=""; blob=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    verify-blob) shift ;;
    --bundle) bundle="$2"; shift 2 ;;
    --certificate-identity|--certificate-oidc-issuer) shift 2 ;;
    *) blob="$1"; shift ;;
  esac
done
[[ -n "$bundle" && -f "$bundle" && -n "$blob" && -f "$blob" ]] || exit 1
[[ "$(cat "$bundle")" == "sig:$(sha256sum "$blob" | awk '{print $1}')" ]]
COSIGN
cosign_digest="$(sha256sum "$T/fake-cosign" | awk '{print $1}')"
printf 'version v3.1.4\nlinux/amd64 %s\nlinux/arm64 %s\n' "$cosign_digest" "$cosign_digest" > "$T/cosign.lock"
REL_CACHE="$T/rel-cache"; mkdir -p "$REL_CACHE"; chmod 0700 "$REL_CACHE"
install -m 0755 "$T/fake-cosign" "$REL_CACHE/cosign-v3.1.4-linux-$arch"

sha_of() { sha256sum "$1" | awk '{print $1}'; }
latest() { printf '{\n  "tag_name": "%s"\n}\n' "$1" > "$MIRROR/latest.json"; }
# publish TAG TREE [COMMIT]: build TREE's two binaries and publish them as TAG.
publish() {
  local tag="$1" tree="$2" commit="${3:-0123456789abcdef0123456789abcdef01234567}" dl="$MIRROR/download/$1" b f
  mkdir -p "$dl"
  for b in auth-server auth-admin; do
    ( cd "$tree" && GOTOOLCHAIN="${GOTOOLCHAIN:-auto}" GOFLAGS=-buildvcs=false go build -ldflags "-buildid=$tag" -o "$dl/$b-linux-$arch" "./cmd/$b" )
  done
  # As the release workflow writes it (jq's layout).
  cat > "$dl/release.json" <<EOF
{
  "schema": 1,
  "tag": "$tag",
  "version": "${tag#v}",
  "commit": "$commit",
  "built_at": "2026-04-19T00:00:00Z",
  "binaries": {
    "auth-server-linux-$arch": {
      "sha256": "$(sha_of "$dl/auth-server-linux-$arch")"
    },
    "auth-admin-linux-$arch": {
      "sha256": "$(sha_of "$dl/auth-admin-linux-$arch")"
    }
  }
}
EOF
  ( cd "$dl" && sha256sum "auth-server-linux-$arch" "auth-admin-linux-$arch" release.json > SHA256SUMS )
  for f in "auth-server-linux-$arch" "auth-admin-linux-$arch" SHA256SUMS; do printf 'sig:%s\n' "$(sha_of "$dl/$f")" > "$dl/$f.sigstore.json"; done
}
# R1 and R2 are this tree; R2 also changes an operator file, a unit and the
# motd, so that installing the files of the right release is visible.
R0=v2026.04.17.1; R1=v2026.04.18.1; R2=v2026.04.19.1
publish "$R1" "$SRC"
SRC2="$T/src2"; cp -a "$SRC" "$SRC2"
echo '# release 2' >> "$SRC2/scripts/doctor.sh"; echo '# release 2' >> "$SRC2/deploy/auth.target"; echo 'release 2' >> "$SRC2/deploy/motd"
publish "$R2" "$SRC2"
# R0 is the last release whose auth-admin carries no operator files and whose
# update.sh works from a source checkout.
LEGACY_REF="${LEGACY_REF:-ec17df9e2c1df8e9083a1abba20d6b21c102914c}"
OLD=""
if git -c safe.directory="$REPO" -C "$REPO" cat-file -e "$LEGACY_REF^{commit}" 2>/dev/null; then
  OLD="$T/old"; mkdir -p "$OLD"
  git -c safe.directory="$REPO" -C "$REPO" archive "$LEGACY_REF" | tar -C "$OLD" --no-same-owner -xf -
  chmod -R go-w "$OLD"
  publish "$R0" "$OLD"
fi
latest "$R1"

# What a production box does not have. git is real for the client bundle only.
for c in go node npm rsync; do
  printf '#!/bin/sh\necho "%s $*" >> "%s/misuse"\nexit 99\n' "$c" "$T" > "$T/stub/$c"
done
cat > "$T/stub/git" <<STUB
#!/usr/bin/env bash
case "\$*" in *"$T/bundle"*) exec /usr/bin/git "\$@" ;; esac
echo "git \$*" >> "$T/misuse"
exit 99
STUB
chmod 0755 "$T"/stub/*

# systemctl stub: start runs the installed binary as the service user.
cat > "$T/stub/systemctl" <<STUB
#!/usr/bin/env bash
set -u
T="$T"; APP="\$(cat "$T/stub/app")"; USER_="$APP_USER"
case "\${1:-}" in
  start|restart)
    pkill -u "\$USER_" -f "\$APP/bin/auth-server" 2>/dev/null; [[ -f "\$T/pid" ]] && kill "\$(cat "\$T/pid")" 2>/dev/null; sleep 0.3
    # LT_FAIL_START=1: nothing starts; =<sha256>: that auth-server does not.
    [[ "\${LT_FAIL_START:-0}" == "1" || "\${LT_FAIL_START:-0}" == "\$(sha256sum "\$APP/bin/auth-server" | cut -d' ' -f1)" ]] && exit 0
    setsid runuser -u "\$USER_" -- env -i PATH=/usr/bin:/bin HOME=/ "\$APP/bin/auth-server" -env "\$APP/.env.local" >"\$T/server.log" 2>&1 </dev/null 9>&- &
    echo \$! > "\$T/pid"
    ;;
  stop) pkill -u "\$USER_" -f "\$APP/bin/auth-server" 2>/dev/null; [[ -f "\$T/pid" ]] && kill "\$(cat "\$T/pid")" 2>/dev/null; rm -f "\$T/pid" ;;
  daemon-reload|enable|is-active) ;;
esac
exit 0
STUB
chmod 0755 "$T/stub/systemctl"
printf '%s' "$APP" > "$T/stub/app"
# install stub: refuses to replace one named binary when asked, to prove a
# failure in the middle of bootstrap's swap puts the previous files back.
cat > "$T/stub/install" <<STUB
#!/usr/bin/env bash
if [[ -n "\${LT_FAIL_INSTALL:-}" ]]; then
  for a in "\$@"; do for f in \$LT_FAIL_INSTALL; do [[ "\$a" == "\$f" ]] && { echo "install stub: refusing \$a" >&2; exit 1; }; done; done
fi
# LT_FAIL_INSTALL_SECOND: the first install to this target succeeds (the
# swap), the second is refused (the restore).
if [[ -n "\${LT_FAIL_INSTALL_SECOND:-}" ]]; then
  for a in "\$@"; do
    if [[ "\$a" == "\$LT_FAIL_INSTALL_SECOND" ]]; then
      n=\$(( \$(cat "$T/stub/second.count" 2>/dev/null || echo 0) + 1 )); echo "\$n" > "$T/stub/second.count"
      [[ "\$n" -ge 2 ]] && { echo "install stub: refusing second install of \$a" >&2; exit 1; }
    fi
  done
fi
# LT_FAIL_INSTALL_ONCE: only the first install to this target is refused, so
# that a rollback can put the previous file back.
if [[ -n "\${LT_FAIL_INSTALL_ONCE:-}" && ! -e "$T/stub/once" ]]; then
  for a in "\$@"; do [[ "\$a" == "\$LT_FAIL_INSTALL_ONCE" ]] && { touch "$T/stub/once"; echo "install stub: refusing \$a" >&2; exit 1; }; done
fi
exec /usr/bin/install "\$@"
STUB
chmod 0755 "$T/stub/install"

# A client bundle: a bare remote, one commit, and a checkout the service user
# owns that carries a planted post-merge hook (the previous layout).
B="$T/bundle-remote"; git init -q --bare "$B"
W="$T/bundle-work"; git clone -q "$B" "$W" 2>/dev/null
# A tracked working-tree symlink, as the real bundles ship (CLAUDE.md -> AGENTS.md).
( cd "$W" && echo 'branding: {}' > manifest.yaml && echo notes > AGENTS.md && ln -s AGENTS.md CLAUDE.md && git add . && git -c user.email=t@t -c user.name=t commit -qm init && git push -q origin HEAD 2>/dev/null )
BENV="$T/bundle-env"; git clone -q --no-hardlinks "$B" "$BENV"  # no shared inodes: the chown below must not touch the remote
BUNDLE_X="$(git -C "$BENV" rev-parse HEAD)"   # before the chown: git refuses a repository owned by someone else
printf '#!/bin/sh\ntouch %s/hooked-env\n' "$T" > "$BENV/.git/hooks/post-merge"; chmod +x "$BENV/.git/hooks/post-merge"; chown -R "$APP_USER:$APP_USER" "$BENV"
# The remote moves on after the legacy checkout was made: the migration must
# start from X, not silently jump to the tip, so a failure can go back to it.
( cd "$W" && echo 'branding: {app_name: Later}' > manifest.yaml && git add . && git -c user.email=t@t -c user.name=t commit -qm later && git push -q origin HEAD 2>/dev/null )
BUNDLE_Y="$(git -C "$W" rev-parse HEAD)"

SEED="$(head -c 32 /dev/urandom | base64)"
MFAKEY="$(head -c 32 /dev/urandom | base64)"
write_env() {  # $1 = path
  cat > "$1" <<ENV
AUTH_ADDR="127.0.0.1:$PORT"
AUTH_HOSTNAME="localhost"
AUTH_DATA_DIR="$APP/data"
AUTH_LOGIN_MODE="password"
AUTH_ISSUER_URL="http://localhost:$PORT"
AUTH_ALLOW_INSECURE_DEV="true"
AUTH_SIGNING_KEY="$SEED"
AUTH_COOKIE_SECURE="false"
AUTH_PASSWORD_COOKIE_NAME="auth_session"
AUTH_CSRF_COOKIE_NAME="auth_csrf"
AUTH_MFA_KEY="$MFAKEY"
AUTH_MFA_KEY_ID="1"
AUTH_EMAIL_DRIVER="stdout"
AUTH_CLIENT_CONFIG_DIR="$BENV"
ENV
}

run_update() {  # [VAR=value...] [-- update.sh arguments]; UPDATE_SH names another copy
  local vars=()
  while [[ $# -gt 0 && "$1" != "--" ]]; do vars+=("$1"); shift; done
  [[ $# -eq 0 ]] || shift
  env -i PATH="$T/stub:/usr/local/bin:/usr/bin:/bin" HOME="$HOMEDIR" TERM=dumb \
    APP_DIR="$APP" APP_USER="$APP_USER" SYSTEMD_DIR="$SYSTEMD" CLI_BIN="$BIN/auth" \
    MOTD_FILE="$T/motd" LOCK_FILE="$T/lock" BUILD_CACHE="$CACHE" AUTH_UPDATE_YES=1 \
    AUTH_RELEASE_BASE_URL="file://$MIRROR/download" AUTH_RELEASE_LATEST_URL="file://$MIRROR/latest.json" \
    AUTH_COSIGN_LOCK="$T/cosign.lock" AUTH_RELEASE_CACHE_DIR="$REL_CACHE" "${vars[@]}" \
    bash "${UPDATE_SH:-$LIBD/update.sh}" "$@"
}
run_boot() {  # APP PREFIX [VAR=value...] [-- bootstrap.sh arguments]
  local app="$1" prefix="$2" vars=(); shift 2
  while [[ $# -gt 0 && "$1" != "--" ]]; do vars+=("$1"); shift; done
  [[ $# -eq 0 ]] || shift
  env -i PATH="$T/stub:/usr/local/bin:/usr/bin:/bin" HOME="$HOMEDIR" TERM=dumb \
    APP_DIR="$app" APP_USER="$APP_USER" CLI_PATH="$prefix/bin/auth" BUILD_CACHE="$CACHE" \
    AUTH_RELEASE_BASE_URL="file://$MIRROR/download" AUTH_RELEASE_LATEST_URL="file://$MIRROR/latest.json" \
    AUTH_COSIGN_LOCK="$T/cosign.lock" AUTH_RELEASE_CACHE_DIR="$REL_CACHE" \
    AUTH_BOOTSTRAP_DRY_RUN=1 AUTH_BOOTSTRAP_NON_INTERACTIVE=1 AUTH_BOOTSTRAP_SKIP_PACKAGES=1 AUTH_BOOTSTRAP_SETUP_CADDY=n "${vars[@]}" \
    bash "$T/operator/bootstrap.sh" "$@"
}
deployed() { sed -n 's/^  "tag": "\(.*\)",$/\1/p' "$APP/release.json"; }
# on_release TAG TREE: binaries, manifest, units, wrapper and operator files
# are all the ones of that release.
on_release() {
  local dl="$MIRROR/download/$1" tree="$2"
  [[ "$(deployed)" == "$1" ]] && cmp "$APP/release.json" "$dl/release.json" \
    && cmp "$APP/bin/auth-server" "$dl/auth-server-linux-$arch" && cmp "$APP/bin/auth-admin" "$dl/auth-admin-linux-$arch" \
    && cmp "$BIN/auth" "$tree/deploy/auth-cli" && cmp "$LIBD/doctor.sh" "$tree/scripts/doctor.sh" \
    && cmp "$LIBD/cosign.lock" "$tree/scripts/cosign.lock" && diff -r "$LIBD/lib" "$tree/scripts/lib" \
    && cmp "$SYSTEMD/auth.target" "$tree/deploy/auth.target" && cmp "$SYSTEMD/auth-server.service" "$tree/deploy/auth-server.service"
}
no_misuse() { [[ ! -e "$T/misuse" ]] || { cat "$T/misuse"; return 1; }; }
cli() {  # run the installed wrapper as root with the test prefix
  env -i PATH="$T/stub:/usr/local/bin:/usr/bin:/bin" HOME="$HOMEDIR" APP_DIR="$APP" APP_USER="$APP_USER" SUDO_USER=tester "$BIN/auth" "$@"
}
layout_ok() {  # runs layout_check with the test's variables
  ( APP_DIR="$APP" APP_USER="$APP_USER" DATA_DIR="$APP/data" ENV_FILE="$APP/.env.local" CLI_BIN="$BIN/auth"
    # shellcheck disable=SC1091
    . "$SRC/scripts/lib/layout.sh"; layout_check )
}
healthy() { curl -fsS --max-time 2 "http://127.0.0.1:$PORT/healthz" >/dev/null; }
owner_mode() { stat -c '%U:%G %a' "$1"; }

# ── 1. a legacy install: everything owned by the service user ─────────
section "legacy install (previous layout) with planted files"
mkdir -p "$APP/data" "$APP/bin"
cp -a "$SRC/." "$APP/"
cp "$MIRROR/download/$R1/auth-server-linux-$arch" "$APP/bin/auth-server"
cp "$MIRROR/download/$R1/auth-admin-linux-$arch" "$APP/bin/auth-admin"
echo old-build >> "$APP/bin/auth-server"                           # built on the box: no release's bytes
echo keep > "$APP/operator-notes.txt"                              # nothing of ours: must survive
mkdir -p "$CACHE/go-build"
write_env "$APP/.env.local"
# Keys a formerly service-writable file could carry: they must never be
# exported into a root process, and the server ignores them.
printf 'LD_PRELOAD="%s/evil.so"\nPATH="%s/evilbin"\nBASH_ENV="%s/evil.sh"\n' "$T" "$T" "$T" >> "$APP/.env.local"
echo 'echo pwned' > "$APP/scripts/lib/evil.sh"                    # a file the service user planted
mkdir -p "$APP/.cache/go-build"                                    # old in-place build cache
ln -s /etc/passwd "$APP/scripts/planted-link"                      # a symlink into the system
chown -R "$APP_USER:$APP_USER" "$APP"; chmod 0600 "$APP/.env.local"
# The installed CLI and units of the legacy layout.
install -m 0755 "$SRC/deploy/auth-cli" "$BIN/auth"
install -m 0644 "$SRC/deploy/auth-server.service" "$SRC/deploy/auth.target" "$SYSTEMD/"
# A database made by a root-run CLI, with root-owned WAL files beside it.
env AUTH_DATA_DIR="$APP/data" AUTH_MFA_KEY="$MFAKEY" "$APP/bin/auth-admin" user list >/dev/null 2>&1 || true
chown -R "$APP_USER:$APP_USER" "$APP/data"; touch "$APP/data/state.db-wal"; chown root:root "$APP/data/state.db-wal"
[[ "$(owner_mode "$APP/scripts/update.sh")" == "$APP_USER:$APP_USER 755" ]] && ok "fixture: tree is service-owned" || bad "fixture ownership"

# ── 2. the one-time migration: new update.sh from the trusted copy ────
section "migration run"
# Untrusted places to run from are refused before anything is sourced.
if UPDATE_SH="$APP/scripts/update.sh" run_update >"$T/update0.log" 2>&1; then bad "update.sh ran from a service-owned directory"; else ok "update.sh refuses to run from a service-owned directory"; fi
grep -q "is owned by $APP_USER; root must own it" "$T/update0.log" && ok "the refusal says why" || bad "refusal: $(tail -2 "$T/update0.log")"
cp -a "$SRC/scripts" "$T/hop"
if UPDATE_SH="$T/hop/update.sh" run_update >"$T/update1.log" 2>&1; then ok "update.sh succeeded"; else bad "update.sh failed"; tail -20 "$T/update1.log"; fi
grep -q 'cannot tell which release is deployed' "$T/update1.log" && ok "an unknown deployed release is said, not guessed" || bad "no warning about the unknown release"
cmp -s "$SRC/deploy/motd" "$T/motd" && [[ "$(stat -c '%a' "$T/motd")" == "644" ]] && ok "update installed deploy/motd (0644)" || bad "motd not installed from deploy/motd"
check on_release "$R1" "$SRC"
[[ "$(owner_mode "$LIBD/update.sh")" == "root:root 755" && "$(owner_mode "$LIBD/lib/layout.sh")" == "root:root 644" ]] && ok "operator files are root's" || bad "operator files: $(owner_mode "$LIBD/update.sh") $(owner_mode "$LIBD/lib/layout.sh")"
[[ "$(ls -A "$APP" | tr '\n' ' ')" == ".env.local bin data operator-notes.txt release.json " ]] && ok "the old source copy is gone from APP_DIR, and nothing else" || bad "APP_DIR holds: $(ls -A "$APP" | tr '\n' ' ')"
check test ! -e "$CACHE"
check no_misuse
check layout_ok
[[ "$(owner_mode "$APP")" == "root:root 755" ]] && ok "APP_DIR root:root 755" || bad "APP_DIR is $(owner_mode "$APP")"
[[ "$(owner_mode "$APP/bin/auth-server")" == "root:root 755" ]] && ok "auth-server root:root 755" || bad "auth-server $(owner_mode "$APP/bin/auth-server")"
[[ "$(owner_mode "$APP/.env.local")" == "root:$APP_USER 640" ]] && ok ".env.local root:$APP_USER 640" || bad ".env.local $(owner_mode "$APP/.env.local")"
[[ "$(owner_mode "$APP/data")" == "$APP_USER:$APP_USER 700" ]] && ok "data $APP_USER 700" || bad "data $(owner_mode "$APP/data")"
[[ "$(owner_mode "$APP/data/state.db-wal")" == "$APP_USER:$APP_USER"* ]] && ok "root-owned WAL file reclaimed for the service" || bad "WAL $(owner_mode "$APP/data/state.db-wal")"
check healthy
[[ "$(stat -c %U "$BENV/.git")" == "root" ]] && ok "bundle named in .env.local re-cloned root-owned" || bad "bundle .git owner $(stat -c %U "$BENV/.git")"
check test ! -e "$BENV/.git/hooks/post-merge"
check test ! -e "$T/hooked-env"
ls -d "$BENV.legacy-"* >/dev/null 2>&1 && ok "legacy bundle checkout kept beside for inspection" || bad "legacy bundle not kept"
grep -q "client bundle updated ${BUNDLE_X:0:12} → ${BUNDLE_Y:0:12}" "$T/update1.log" && [[ "$(git -C "$BENV" rev-parse HEAD)" == "$BUNDLE_Y" ]] && ok "re-cloned bundle starts on the commit the service had, then follows its remote" || bad "bundle at $(git -C "$BENV" rev-parse HEAD), had $BUNDLE_X, remote $BUNDLE_Y"
if pgrep -u "$APP_USER" -f "$APP/bin/auth-server" >/dev/null; then ok "auth-server runs as $APP_USER"; else bad "auth-server is not running as $APP_USER"; fi
if pgrep -u root -f "^$APP/bin/auth-server" >/dev/null; then bad "an auth-server process runs as root"; else ok "no auth-server process runs as root"; fi
check runuser -u "$APP_USER" -- test -r "$APP/.env.local"
check bash -c "! runuser -u $APP_USER -- test -w '$APP/.env.local'"
check bash -c "! runuser -u $APP_USER -- test -w '$LIBD/update.sh'"
[[ "$(owner_mode "$BIN/auth")" == "root:root 755" ]] && ok "installed CLI root:root 755" || bad "CLI $(owner_mode "$BIN/auth")"

# ── 3. idempotent re-run ──────────────────────────────────────────────
section "re-run is idempotent"
tree_state() { find "$APP" "$LIBD" "$BIN" -path "$APP/data" -prune -o -printf '%p %U %G %m %T@\n' | sort | sha256sum; }
before="$(tree_state)"
if run_update >"$T/update2.log" 2>&1; then ok "second update.sh succeeded"; else bad "second update.sh failed"; tail -20 "$T/update2.log"; fi
after="$(tree_state)"
grep -q "already on $R1 — nothing to update" "$T/update2.log" && ok "nothing to update is said" || bad "re-run: $(tail -3 "$T/update2.log")"
[[ "$before" == "$after" ]] && ok "re-run changed no owner, mode, time or path outside data/" || bad "re-run changed the tree"
# Operator files others can write are not run at all.
chmod g+w "$LIBD/lib/envfile.sh"
if run_update >"$T/update2a.log" 2>&1; then bad "update ran beside a group-writable library"; else ok "update refuses to run beside a group-writable library"; fi
chmod g-w "$LIBD/lib/envfile.sh"
# Nothing to install, but the box drifted: a changed operator file and a
# missing motd are put right, and a changed binary is installed again.
echo '# drift' >> "$LIBD/doctor.sh"; rm "$T/motd"
run_update >"$T/update2b.log" 2>&1 || bad "healing run failed"
[[ -f "$T/motd" ]] && on_release "$R1" "$SRC" >/dev/null && ok "drifted operator files and motd are put back" || bad "drift kept: $(tail -3 "$T/update2b.log")"
echo tampered >> "$APP/bin/auth-admin"
run_update >"$T/update2c.log" 2>&1 || bad "reinstall run failed"
check on_release "$R1" "$SRC"
check no_misuse
[[ "$(ls -d "$BENV.legacy-"* | wc -l)" -eq 1 ]] && ok "a root-owned bundle with a tracked symlink is kept on re-run, not re-cloned again" || bad "bundle re-cloned again on re-run: $(ls -d "$BENV.legacy-"* | wc -l) legacy copies"
[[ -L "$BENV/CLAUDE.md" && "$(stat -c %U "$BENV/CLAUDE.md")" == "root" ]] && ok "tracked symlink present and root-owned in the migrated bundle" || bad "tracked symlink missing or not root's"
check layout_ok
check healthy

# ── 4. the CLI wrapper runs auth-admin and sqlite3 as the service user ─
section "CLI wrapper"
if out="$(cli user list 2>&1)"; then ok "auth user list via wrapper"; else bad "auth user list: $out"; fi
if out="$(printf 'a long enough passphrase 123\na long enough passphrase 123\n' | cli user create alice@example.com 2>&1)"; then ok "auth user create via wrapper"; else bad "user create: $out"; fi
if out="$(cli user mfa-required alice@example.com on 2>&1)"; then ok "auth user mfa-required via wrapper"; else bad "mfa-required: $out"; fi
actor="$(sqlite3 "$APP/data/state.db" "select metadata from audit_events where event_type='mfa.required_set' order by id desc limit 1")"
[[ "$actor" == *'cli:tester'* ]] && ok "audit attribution cli:tester survives runuser" || bad "audit actor: $actor"
[[ -z "$(find "$APP/data" ! -user "$APP_USER" -print -quit)" ]] && ok "no root-owned files in data/ after CLI use" || bad "root-owned files in data/: $(find "$APP/data" ! -user "$APP_USER")"
if out="$(cli backup 2>&1)"; then ok "auth backup via wrapper"; else bad "backup: $out"; fi
bk="$(ls -t "$APP/data/backups"/auth-*.db | head -1)"
[[ "$(owner_mode "$bk")" == "$APP_USER:$APP_USER 600" ]] && ok "backup file $APP_USER 600" || bad "backup $(owner_mode "$bk")"
if cli env check >"$T/envcheck.log" 2>&1; then ok "auth env check passes"; else bad "auth env check failed"; cat "$T/envcheck.log"; fi
grep -q "owned by root:$APP_USER" "$T/envcheck.log" && ok "env check reports root:$APP_USER" || bad "env check output"
# Secrets never reach a command line: the service user's process sees them in its environment only.
if out="$(cli pubkey 2>&1)"; then ok "auth pubkey via wrapper (AUTH_SIGNING_KEY passed through the environment)"; else bad "pubkey: $out"; fi

# ── 5. new release, rollback, downgrade ───────────────────────────────
section "rollback"
latest "$R2"
R2_SERVER="$(sha_of "$MIRROR/download/$R2/auth-server-linux-$arch")"
state_of_release() { cat "$SYSTEMD"/* "$BIN/auth" "$APP/release.json" "$APP"/bin/* "$LIBD"/*.sh "$LIBD"/lib/* "$LIBD"/deploy/* | sha256sum; }
before="$(state_of_release)"
if run_update LT_FAIL_START="$R2_SERVER" >"$T/update3.log" 2>&1; then bad "update with a failing start reported success"; else ok "update with a failing start exits non-zero"; fi
grep -q "rolling back to $R1" "$T/update3.log" && ok "rollback ran" || bad "no rollback in log: $(tail -3 "$T/update3.log")"
grep -q 'the service is healthy on them' "$T/update3.log" && ok "the previous release is healthy again" || bad "rollback: $(tail -3 "$T/update3.log")"
[[ "$(state_of_release)" == "$before" ]] && ok "binaries, manifest, units, wrapper and operator files are the previous ones" || bad "rollback left a mix"
check on_release "$R1" "$SRC"
check layout_ok
check healthy
ls "$APP/data/backups"/pre-update-*.db >/dev/null 2>&1 && ok "pre-update database snapshot written" || bad "no pre-update snapshot"
# A failure inside the guarded swap (the second binary) rolls back too.
if run_update LT_FAIL_INSTALL_ONCE="$APP/bin/auth-admin" >"$T/update5.log" 2>&1; then bad "update with a failing install reported success"; else ok "update with a failing install exits non-zero"; fi
grep -q 'swap failed mid-install' "$T/update5.log" && ok "mid-swap failure took the rollback path" || bad "mid-swap failure did not roll back"
[[ "$(state_of_release)" == "$before" ]] && ok "nothing of the new release is left after the mid-swap rollback" || bad "mid-swap rollback left a mix"
check layout_ok
check healthy
[[ "$(ls -A "$(dirname "$LIBD")")" == auth ]] && ok "no temporary directory left beside the operator files" || bad "left: $(ls -A "$(dirname "$LIBD")")"

section "update to a new release"
if printf 'n\n' | run_update AUTH_UPDATE_YES=0 >"$T/update6.log" 2>&1; then bad "a declined update reported success"; else ok "a declined update changes nothing"; fi
check on_release "$R1" "$SRC"
if run_update >"$T/update7.log" 2>&1; then ok "update to $R2 succeeded"; else bad "update to $R2 failed"; tail -20 "$T/update7.log"; fi
check on_release "$R2" "$SRC2"
check cmp "$T/motd" "$SRC2/deploy/motd"
grep -q "sudo auth update --tag $R1 --allow-downgrade" "$T/update7.log" && ok "the way back is printed" || bad "no way back in the output"
check layout_ok
check healthy

section "downgrade"
if run_update -- --tag "$R1" >"$T/down1.log" 2>&1; then bad "downgrade without --allow-downgrade succeeded"; else ok "downgrade refused without --allow-downgrade"; fi
grep -q "older than the deployed $R2" "$T/down1.log" && ok "the refusal explains why" || bad "refusal: $(tail -2 "$T/down1.log")"
check on_release "$R2" "$SRC2"
# GitHub no longer has it: the verified copy the box kept is used.
mv "$MIRROR/download/$R1" "$T/pruned"
if run_update -- --tag "$R1" --allow-downgrade >"$T/down2.log" 2>&1; then ok "downgrade with --allow-downgrade, from the box's own copy"; else bad "downgrade failed"; tail -20 "$T/down2.log"; fi
mv "$T/pruned" "$MIRROR/download/$R1"
check on_release "$R1" "$SRC"
check healthy
if run_update -- --from-source >"$T/fs.log" 2>&1 || ! grep -q 'never builds on the box' "$T/fs.log"; then bad "--from-source: $(tail -2 "$T/fs.log")"; else ok "--from-source is refused with the reason"; fi

section "a release that does not verify"
cp -a "$MIRROR/download/$R2" "$T/good-r2"; mv "$REL_CACHE/releases/$R2" "$T/cached-r2"
echo tampered >> "$MIRROR/download/$R2/auth-admin-linux-$arch"
if run_update >"$T/tamper.log" 2>&1; then bad "a tampered release was installed"; else ok "a tampered release is refused"; fi
grep -q 'nothing was changed' "$T/tamper.log" && ok "and the box is said to be unchanged" || bad "tamper: $(tail -2 "$T/tamper.log")"
rm -rf "$MIRROR/download/$R2"; mv "$T/good-r2" "$MIRROR/download/$R2"; mv "$T/cached-r2" "$REL_CACHE/releases/$R2"
check on_release "$R1" "$SRC"
check healthy

if [[ -n "$OLD" ]]; then
  section "downgrade to a release from before binary-only installs"
  if run_update -- --tag "$R0" --allow-downgrade >"$T/down0.log" 2>&1; then ok "downgrade to $R0 succeeded"; else bad "downgrade to $R0 failed"; tail -20 "$T/down0.log"; fi
  [[ "$(deployed)" == "$R0" ]] && cmp -s "$APP/bin/auth-server" "$MIRROR/download/$R0/auth-server-linux-$arch" && ok "its binaries are installed" || bad "deployed: $(deployed)"
  check cmp "$LIBD/update.sh" "$SRC/scripts/update.sh"
  check healthy
  if run_update >"$T/up0.log" 2>&1; then ok "and back up again with auth update"; else bad "update from $R0 failed"; tail -20 "$T/up0.log"; fi
  check on_release "$R2" "$SRC2"
fi
check no_misuse

# ── 6. library guards ─────────────────────────────────────────────────
section "layout library guards"
lib_call() { ( APP_DIR="$1" APP_USER="$APP_USER" DATA_DIR="$1/data" ENV_FILE="$1/.env.local" CLI_BIN="$T/guard-prefix/bin/auth" BUILD_CACHE="$CACHE"; shift
  # shellcheck disable=SC1091
  . "$SRC/scripts/lib/layout.sh"; "$@" ); }
G="$T/guard"; mkdir -p "$G/data"; write_env "$G/env.real"; ln -s "$G/env.real" "$G/.env.local"
if lib_call "$G" layout_apply >/dev/null 2>&1; then bad "layout_apply accepted a symlinked env file"; else ok "layout_apply refuses a symlinked env file"; fi
rm "$G/.env.local"; write_env "$G/.env.local"
# Only the two binaries and the manifest leave the staging directory.
MANIFEST="$MIRROR/download/$R1/release.json"
S2="$T/staging2"; mkdir -p "$S2/bin"; cp "$APP/bin/auth-server" "$APP/bin/auth-admin" "$S2/bin/"; cp "$MANIFEST" "$S2/release.json"; mkdir -p "$S2/scripts/lib"; echo evil > "$S2/scripts/lib/evil.sh"
lib_call "$G" layout_install_binaries "$S2" >/dev/null 2>&1 && ok "layout_install_binaries ran" || bad "layout_install_binaries failed"
check test ! -e "$G/scripts"
[[ "$(owner_mode "$G/release.json")" == "root:root 644" ]] && ok "release.json installed root:root 644" || bad "release.json $(owner_mode "$G/release.json")"
# Operator files: links and special files are refused, a stale file goes.
OPS="$T/ops"; env -i "$APP/bin/auth-admin" extract-deploy "$OPS"
GL="$T/guard-prefix/lib/auth"; mkdir -p "$GL"; echo stale > "$GL/stale.sh"
lib_call "$G" layout_install_operator "$OPS" >/dev/null 2>&1 && ok "layout_install_operator ran" || bad "layout_install_operator failed"
check test ! -e "$GL/stale.sh"
check lib_call "$G" layout_operator_current "$OPS"
ln -s /etc/passwd "$OPS/link"
if lib_call "$G" layout_install_operator "$OPS" >/dev/null 2>&1; then bad "operator files with a symlink were installed"; else ok "layout_install_operator refuses a symlink among the files"; fi
rm "$OPS/link"; mv "$GL" "$T/guard-lib-real"; ln -s "$T/guard-lib-real" "$GL"
if lib_call "$G" layout_install_operator "$OPS" >/dev/null 2>&1; then bad "operator files were installed through a symlink"; else ok "layout_install_operator refuses a symlinked destination"; fi
# A staged binary that is a symlink to a root-only file (planted by the
# service user between build and install) must never be installed; nor one
# the service user still owns.
echo "root-only sentinel" > "$T/rootsecret"; chmod 0600 "$T/rootsecret"
S7="$T/staging-link"; mkdir -p "$S7/bin"; cp "$APP/bin/auth-admin" "$S7/bin/auth-admin"; ln -s "$T/rootsecret" "$S7/bin/auth-server"; chown -R root:root "$S7"
G7="$T/guard-link"; mkdir -p "$G7/data"; write_env "$G7/.env.local"
if lib_call "$G7" layout_install_binaries "$S7" >/dev/null 2>&1; then bad "a symlinked staged binary was installed"; else ok "layout_install_binaries refuses a symlinked staged binary"; fi
if [[ -e "$G7/bin/auth-server" ]] && grep -q "root-only sentinel" "$G7/bin/auth-server" 2>/dev/null; then bad "the root-only sentinel was copied into bin/"; else ok "no root-only content reached bin/"; fi
# Nor is one from a staging directory the service user could have written to.
S8="$T/staging-owned"; mkdir -p "$S8/bin"; cp "$APP/bin/auth-server" "$APP/bin/auth-admin" "$S8/bin/"; cp "$MANIFEST" "$S8/release.json"; chown "$APP_USER" "$S8/bin/auth-server"
if lib_call "$G7" layout_install_binaries "$S8" >/dev/null 2>&1; then bad "a service-owned staged binary was installed"; else ok "layout_install_binaries refuses a service-owned staged binary"; fi
# A staged output swapped for a FIFO (would block forever) or for a device
# (would never end) is refused, and quickly.
SF="$T/staging-fifo"; mkdir -p "$SF/bin"; cp "$APP/bin/auth-admin" "$SF/bin/auth-admin"; mkfifo "$SF/bin/auth-server"; chown -R root:root "$SF"; chmod -R a+rX "$SF"
started=$(date +%s)
if lib_call "$G7" layout_install_binaries "$SF" >/dev/null 2>&1; then bad "a FIFO staged output was installed"; else ok "layout_install_binaries refuses a FIFO staged output"; fi
[[ $(( $(date +%s) - started )) -lt 100 ]] && ok "the refusal did not hang" || bad "refusal took too long"
SD="$T/staging-dev"; mkdir -p "$SD/bin"; cp "$APP/bin/auth-admin" "$SD/bin/auth-admin"; ln -s /dev/zero "$SD/bin/auth-server"; chown -R -h root:root "$SD"
if LAYOUT_MAX_BINARY_BYTES=1048576 lib_call "$G7" layout_install_binaries "$SD" >/dev/null 2>&1; then bad "an endless staged output was installed"; else ok "layout_install_binaries refuses an endless staged output"; fi
# Regular files that pass the shape guard but fail the content checks: a
# non-ELF file, and an ELF-headed file larger than the cap.
SN="$T/staging-notelf"; mkdir -p "$SN/bin"; cp "$APP/bin/auth-admin" "$SN/bin/auth-admin"; printf '#!/bin/sh\necho not a binary\n' > "$SN/bin/auth-server"; chown -R root:root "$SN"; chmod -R a+rX "$SN"
if lib_call "$G7" layout_install_binaries "$SN" >/dev/null 2>&1; then bad "a non-ELF staged output was installed"; else ok "layout_install_binaries refuses a non-ELF staged output"; fi
if [[ -e "$G7/bin/auth-server" ]] && grep -q "not a binary" "$G7/bin/auth-server" 2>/dev/null; then bad "the non-ELF file reached bin/"; else ok "no non-ELF content reached bin/"; fi
SB="$T/staging-big"; mkdir -p "$SB/bin"; { printf '\x7fELF'; head -c 1020 /dev/zero; } > "$SB/bin/auth-admin"; { printf '\x7fELF'; head -c 4092 /dev/zero; } > "$SB/bin/auth-server"; cp "$MANIFEST" "$SB/release.json"; chown -R root:root "$SB"; chmod -R a+rX "$SB"
if LAYOUT_MAX_BINARY_BYTES=2048 lib_call "$G7" layout_install_binaries "$SB" >/dev/null 2>&1; then bad "a staged output over the cap was installed"; else ok "layout_install_binaries refuses a staged output over the byte cap"; fi
LAYOUT_MAX_BINARY_BYTES=8192 lib_call "$G7" layout_install_binaries "$SB" >/dev/null 2>&1 && ok "the same file installs under a cap that fits it (the cap is what refused it)" || bad "cap-fitting install failed"
[[ "$(stat -c %s "$G7/bin/auth-server")" == 4096 ]] && ok "installed copy is the full 4096 bytes" || bad "installed copy size $(stat -c %s "$G7/bin/auth-server")"
S9="$(mktemp -d /var/lib/auth-layout-stage.XXXXXX)"
( export AUTH_RELEASE_BASE_URL="file://$MIRROR/download" AUTH_COSIGN_LOCK="$T/cosign.lock" AUTH_RELEASE_CACHE_DIR="$REL_CACHE"
  . "$SRC/scripts/lib/release.sh"; lib_call "$G7" layout_stage_release "$S9" "$R1" ) >/dev/null 2>&1 && ok "layout_stage_release ran" || bad "layout_stage_release failed"
[[ -z "$(find "$S9" \( ! -user root -o -perm /022 \) -print -quit)" ]] && ok "staging copy is root's and unwritable by others" || bad "staging copy service-owned or writable"
runuser -u "$APP_USER" -- "$S9/bin/auth-server" -check-config -env "$APP/.env.local" >/dev/null 2>&1 && ok "service user can run the staged binary for the pre-flight" || bad "pre-flight cannot execute the staged binary"
rm -rf "$S9"
# A service-owned source tree is refused as an install source.
S3="$T/src-owned"; mkdir -p "$S3"; chown "$APP_USER" "$S3"
if lib_call "$G" layout_require_trusted "$S3" >/dev/null 2>&1; then bad "service-owned source accepted"; else ok "layout_require_trusted refuses a service-owned source"; fi
# env file read as data: a command in it is not executed.
E="$T/evil.env"; printf 'AUTH_HOSTNAME="quoted # not a comment"\nAUTH_ADDR=127.0.0.1:1 # comment\n$(touch %s/executed)\nBAD LINE\n' "$T" > "$E"
out="$(lib_call "$G" eval 'layout_read_env "$E"; printf "%s|%s" "$AUTH_HOSTNAME" "$AUTH_ADDR"' 2>/dev/null || true)"
[[ "$out" == "quoted # not a comment|127.0.0.1:1" ]] && ok "layout_read_env parses quotes and comments" || bad "layout_read_env gave '$out'"
check test ! -e "$T/executed"
out="$(lib_call "$G" eval 'layout_read_env "$APP/.env.local"; printf "%s|%s|%s" "${LD_PRELOAD:-unset}" "${BASH_ENV:-unset}" "$AUTH_HOSTNAME"' 2>/dev/null || true)"
[[ "$out" == "unset|unset|localhost" ]] && ok "layout_read_env exports AUTH_* only (LD_PRELOAD, BASH_ENV dropped)" || bad "layout_read_env control keys: '$out'"
if lib_call "$G" env DATA_DIR="$G/data/nested" bash -c 'true' >/dev/null 2>&1 && ( APP_DIR="$G" APP_USER="$APP_USER" DATA_DIR="$G/data/nested"; . "$SRC/scripts/lib/layout.sh"; layout_require_data_dir ) >/dev/null 2>&1; then bad "nested data dir accepted"; else ok "layout_require_data_dir refuses a nested data dir"; fi
if ( APP_DIR="$G" APP_USER="$APP_USER" DATA_DIR="$T/outside-missing"; . "$SRC/scripts/lib/layout.sh"; layout_require_data_dir ) >/dev/null 2>&1; then bad "missing external data dir accepted"; else ok "layout_require_data_dir refuses an external data dir that does not exist"; fi
# A legacy env pointing AUTH_DATA_DIR at a system directory must be refused
# before anything is chowned or chmodded there.
V="$T/victim"; mkdir -p "$V"; echo secret > "$V/shadow"; chmod 0755 "$V"; chmod 0644 "$V/shadow"
vbefore="$(stat -c '%U:%G %a' "$V" "$V/shadow")"
if ( APP_DIR="$G" APP_USER="$APP_USER" DATA_DIR="$V" ENV_FILE="$G/.env.local" ; . "$SRC/scripts/lib/layout.sh"; layout_apply ) >/dev/null 2>&1; then bad "layout_apply accepted a root-owned external data dir"; else ok "layout_apply refuses an external data dir the service does not own"; fi
[[ "$(stat -c '%U:%G %a' "$V" "$V/shadow")" == "$vbefore" ]] && ok "the refused directory was not touched" || bad "victim directory changed"
# A prepared external data dir (owned by the service, root-owned parents) is accepted.
X="$T/ext-data"; install -d -m 0700 -o "$APP_USER" -g "$APP_USER" "$X"
( APP_DIR="$G" APP_USER="$APP_USER" DATA_DIR="$X"; . "$SRC/scripts/lib/layout.sh"; layout_require_data_dir ) >/dev/null 2>&1 && ok "layout_require_data_dir accepts a prepared external data dir" || bad "prepared external data dir refused"
# A hard link into the data dir is not re-owned (it may be a system file).
H="$G/data/linked"; echo other > "$T/other-owner-file"; chown root:root "$T/other-owner-file"; ln "$T/other-owner-file" "$H" 2>/dev/null || cp "$T/other-owner-file" "$H"
( APP_DIR="$G" APP_USER="$APP_USER" DATA_DIR="$G/data" ENV_FILE="$G/.env.local" ; . "$SRC/scripts/lib/layout.sh"; layout_apply ) >/dev/null 2>&1 || true
if [[ "$(stat -c %h "$H")" -gt 1 ]]; then
  [[ "$(stat -c %U "$T/other-owner-file")" == "root" ]] && ok "a hard-linked file inside data/ keeps its owner" || bad "hard-linked file re-owned to the service"
else
  ok "hard links unavailable here; skipped"
fi
S4="$T/src-groupw"; mkdir -p "$S4/scripts"; echo x > "$S4/scripts/x.sh"; chmod g+w "$S4/scripts/x.sh"
if lib_call "$G" layout_require_trusted "$S4" >/dev/null 2>&1; then bad "group-writable file in source accepted"; else ok "layout_require_trusted refuses a group-writable file in the source"; fi
# A root-owned symlink pointing at a service-writable file must not pass.
S5="$T/src-link"; mkdir -p "$S5/scripts/lib"; echo x > "$S5/scripts/lib/real.sh"; mkdir -p "$T/svc"; chown "$APP_USER" "$T/svc"; echo evil > "$T/svc/layout.sh"; ln -s "$T/svc/layout.sh" "$S5/scripts/lib/layout.sh"
if lib_call "$G" layout_require_trusted "$S5" >/dev/null 2>&1; then bad "symlink in source accepted"; else ok "layout_require_trusted refuses a symlink in the source"; fi
# A checkout owned by another unprivileged user is not trusted either.
S6="$T/src-nobody"; mkdir -p "$S6/scripts"; echo x > "$S6/scripts/x.sh"; chown -R nobody "$S6"
if lib_call "$G" layout_require_trusted "$S6" >/dev/null 2>&1; then bad "source owned by another user accepted"; else ok "layout_require_trusted refuses a source owned by another user"; fi
# A bundle owned by another unprivileged user is re-cloned, not kept.
BN="$T/bundle-nobody"; git clone -q --no-hardlinks "$B" "$BN"; chown -R nobody "$BN"
lib_call "$G" layout_bundle_migrate "$BN" >/dev/null 2>&1 && ok "layout_bundle_migrate ran on a bundle owned by another user" || bad "migrate failed on other-user bundle"
[[ "$(stat -c %U "$BN/.git/config")" == "root" ]] && ls -d "$BN.legacy-"* >/dev/null 2>&1 && ok "bundle owned by another user was re-cloned root-owned" || bad "other-user bundle kept: $(stat -c %U "$BN/.git/config")"
# A legacy bundle on a commit the remote does not have fails closed and is left in place.
BM="$T/bundle-missing"; git clone -q --no-hardlinks "$B" "$BM"; ( cd "$BM" && echo local > local.txt && git add . && git -c user.email=t@t -c user.name=t commit -qm local-only ); missing_head="$(git -C "$BM" rev-parse HEAD)"; chown -R "$APP_USER:$APP_USER" "$BM"
# A legacy bundle on a branch the remote does not have fails closed too.
BB="$T/bundle-branch"; git clone -q --no-hardlinks "$B" "$BB"; git -C "$BB" checkout -q -b local-only-branch; chown -R "$APP_USER:$APP_USER" "$BB"
if lib_call "$G" layout_bundle_migrate "$BB" >/dev/null 2>&1; then bad "migration silently moved a bundle whose branch the remote lacks"; else ok "layout_bundle_migrate fails closed when the old branch is not on the remote"; fi
[[ "$(stat -c %U "$BB/.git")" == "$APP_USER" ]] && ok "the branch-less bundle was left untouched" || bad "branch-less bundle changed"
# A tag named like the missing remote branch must not satisfy the branch check.
git -C "$W" tag "origin/local-only-branch" 2>/dev/null; git -C "$W" push -q origin "refs/tags/origin/local-only-branch" 2>/dev/null
if lib_call "$G" layout_bundle_migrate "$BB" >/dev/null 2>&1; then bad "a tag named origin/<branch> satisfied the branch check"; else ok "a tag named like the remote branch does not satisfy the branch check"; fi
[[ "$(stat -c %U "$BB/.git")" == "$APP_USER" ]] && ok "still untouched after the tag-collision attempt" || bad "bundle changed on tag collision"
# A detached legacy checkout is refused (it could not pull before; it must not start).
BDH="$T/bundle-detached"; git clone -q --no-hardlinks "$B" "$BDH"; git -C "$BDH" checkout -q --detach; chown -R "$APP_USER:$APP_USER" "$BDH"
if lib_call "$G" layout_bundle_migrate "$BDH" >/dev/null 2>&1; then bad "a detached legacy bundle was migrated onto a branch"; else ok "layout_bundle_migrate refuses a detached legacy checkout"; fi
[[ "$(stat -c %U "$BDH/.git")" == "$APP_USER" ]] && ok "the detached bundle was left untouched" || bad "detached bundle changed"
# The migrated bundle tracks its remote branch explicitly.
[[ "$(git -C "$BENV" rev-parse --symbolic-full-name '@{upstream}' 2>/dev/null)" == refs/remotes/origin/* ]] && ok "migrated bundle tracks its remote branch" || bad "migrated bundle has no upstream"
# A remote with BOTH a branch and a tag named origin/<branch>: migration must still succeed.
( cd "$W" && git checkout -q -b brand && echo brand > brand.txt && git add . && git -c user.email=t@t -c user.name=t commit -qm brand && git push -q origin brand 2>/dev/null && git tag origin/brand && git push -q origin refs/tags/origin/brand 2>/dev/null )
BR="$T/bundle-brand"; git clone -q --no-hardlinks -b brand "$B" "$BR"; brand_head="$(git -C "$BR" rev-parse HEAD)"; chown -R "$APP_USER:$APP_USER" "$BR"
if lib_call "$G" layout_bundle_migrate "$BR" >/dev/null 2>&1; then ok "layout_bundle_migrate handles a branch and a tag sharing the name origin/<branch>"; else bad "migration failed when a tag shadows the remote branch name"; fi
[[ "$(git -C "$BR" rev-parse HEAD 2>/dev/null)" == "$brand_head" && "$(git -C "$BR" rev-parse --symbolic-full-name '@{upstream}' 2>/dev/null)" == "refs/remotes/origin/brand" ]] && ok "re-cloned bundle on the same commit tracking refs/remotes/origin/brand" || bad "bundle-brand: head $(git -C "$BR" rev-parse HEAD 2>/dev/null) upstream $(git -C "$BR" rev-parse --symbolic-full-name '@{upstream}' 2>/dev/null)"
if lib_call "$G" layout_bundle_migrate "$BM" >/dev/null 2>&1; then bad "migration adopted the remote tip for a commit the remote lacks"; else ok "layout_bundle_migrate fails closed when the old commit is not on the remote"; fi
[[ "$(stat -c %U "$BM/.git")" == "$APP_USER" && -f "$BM/local.txt" ]] && ok "the un-migratable bundle was left untouched" || bad "un-migratable bundle changed"
[[ -z "$(ls -d "$BM.fresh."* 2>/dev/null)" ]] && ok "no temporary clone left behind" || bad "temporary clone left behind"
: "$missing_head"
# A legacy bundle with a planted hook is re-cloned root-owned, hook gone.
BD="$T/bundle"; git clone -q --no-hardlinks "$B" "$BD"; git -C "$BD" reset -q --hard HEAD~1; printf '#!/bin/sh\ntouch %s/hooked\n' "$T" > "$BD/.git/hooks/post-merge"; chmod +x "$BD/.git/hooks/post-merge"; chown -R "$APP_USER:$APP_USER" "$BD"
lib_call "$G" layout_bundle_migrate "$BD" >/dev/null 2>&1 && ok "layout_bundle_migrate ran" || bad "layout_bundle_migrate failed"
[[ "$(stat -c %U "$BD/.git")" == "root" ]] && ok "bundle re-cloned root-owned" || bad "bundle .git owner $(stat -c %U "$BD/.git")"
check test ! -e "$BD/.git/hooks/post-merge"
ls -d "$BD.legacy-"* >/dev/null 2>&1 && ok "legacy bundle kept beside for inspection" || bad "legacy bundle not kept"
bd_before="$(git -C "$BD" rev-parse HEAD)"
lib_call "$G" layout_bundle_git "$BD" pull --ff-only --quiet >/dev/null 2>&1 && ok "root pull in migrated bundle" || bad "pull failed"
check test ! -e "$T/hooked"
# A run that advanced the bundle and then failed puts it back where the
# service had it; a bundle already there, or no recorded commit, is left alone.
[[ "$(git -C "$BD" rev-parse HEAD)" != "$bd_before" ]] && ok "pull moved the bundle" || bad "pull did not move the bundle"
lib_call "$G" layout_bundle_restore "$BD" "$bd_before" >/dev/null 2>&1 && ok "layout_bundle_restore ran" || bad "layout_bundle_restore failed"
[[ "$(git -C "$BD" rev-parse HEAD)" == "$bd_before" ]] && ok "bundle back on the commit the service had" || bad "bundle at $(git -C "$BD" rev-parse HEAD), wanted $bd_before"
lib_call "$G" layout_bundle_restore "$BD" "" >/dev/null 2>&1 && [[ "$(git -C "$BD" rev-parse HEAD)" == "$bd_before" ]] && ok "restore with no recorded commit is a no-op" || bad "empty restore changed the bundle"
if lib_call "$G" layout_bundle_restore "$BD" "0000000000000000000000000000000000000000" >/dev/null 2>&1; then bad "restore to an unknown commit reported success"; else ok "restore to an unknown commit fails"; fi

# ── 7. fresh install through bootstrap (dry run, non-interactive) ──────
section "bootstrap fresh install (DRY_RUN, non-interactive, password mode)"
APP2="$T/app2"
# From the files the verified auth-admin writes, as install.sh runs it.
env -i "$MIRROR/download/$R1/auth-admin-linux-$arch" extract-deploy "$T/operator"
latest "$R1"
if run_boot "$APP2" "$T/p2" AUTH_BOOTSTRAP_HOSTNAME=localhost AUTH_BOOTSTRAP_LOGIN_MODE=password AUTH_BOOTSTRAP_COOKIE_SECURE=n AUTH_BOOTSTRAP_BRAND_NAME='North "Wind" \ Co' >"$T/bootstrap.log" 2>&1; then ok "bootstrap succeeded"; else bad "bootstrap failed"; tail -25 "$T/bootstrap.log"; fi
# The brand name round-trips exactly through the env file, quotes and
# backslash included, as the server reads it and as the re-run reader does.
grep -qF 'AUTH_BRAND_NAME="North \"Wind\" \\ Co"' "$APP2/.env.local" && ok "brand written with the file's escaping" || bad "brand line: $(grep '^AUTH_BRAND_NAME=' "$APP2/.env.local")"
[[ "$( { APP_DIR="$APP2" APP_USER="$APP_USER"; . "$SRC/scripts/lib/layout.sh"; layout_read_env "$APP2/.env.local"; printf '%s' "$AUTH_BRAND_NAME"; } 2>/dev/null)" == 'North "Wind" \ Co' ]] && ok "re-run reader decodes the escaped brand exactly" || bad "reader decoded: $( { APP_DIR="$APP2" APP_USER="$APP_USER"; . "$SRC/scripts/lib/layout.sh"; layout_read_env "$APP2/.env.local"; printf '%s' "$AUTH_BRAND_NAME"; } 2>/dev/null)"
( APP_DIR="$APP2" APP_USER="$APP_USER" DATA_DIR="$APP2/data" ENV_FILE="$APP2/.env.local" CLI_BIN="$T/p2/bin/auth"
  # shellcheck disable=SC1091
  . "$SRC/scripts/lib/layout.sh"; layout_check ) && ok "fresh install follows the layout" || bad "fresh install layout"
[[ "$(owner_mode "$APP2/.env.local")" == "root:$APP_USER 640" ]] && ok "bootstrap env root:$APP_USER 640" || bad "bootstrap env $(owner_mode "$APP2/.env.local" 2>&1)"
[[ "$(owner_mode "$T/p2/bin/auth")" == "root:root 755" ]] && ok "bootstrap CLI root:root 755" || bad "CLI2 $(owner_mode "$T/p2/bin/auth" 2>&1)"
# Re-run keeps settings and stays in layout (env file read as data).
echo 'AUTH_RETURN_TO_HOSTS="a.example.com"' >> "$APP2/.env.local"
if run_boot "$APP2" "$T/p2" AUTH_BOOTSTRAP_COOKIE_SECURE=n >"$T/bootstrap2.log" 2>&1; then ok "bootstrap re-run succeeded"; else bad "bootstrap re-run failed"; tail -25 "$T/bootstrap2.log"; fi
grep -q '^AUTH_RETURN_TO_HOSTS="a.example.com"' "$APP2/.env.local" && ok "re-run kept an unknown setting" || bad "re-run lost AUTH_RETURN_TO_HOSTS"
grep -q '^AUTH_HOSTNAME="localhost"' "$APP2/.env.local" && ok "re-run kept the hostname from the env file (read as data)" || bad "re-run hostname"
grep -qF 'AUTH_BRAND_NAME="North \"Wind\" \\ Co"' "$APP2/.env.local" && ok "re-run kept the escaped brand byte for byte" || bad "re-run brand line: $(grep '^AUTH_BRAND_NAME=' "$APP2/.env.local")"
[[ "$(owner_mode "$APP2/.env.local")" == "root:$APP_USER 640" ]] && ok "re-run env root:$APP_USER 640" || bad "re-run env $(owner_mode "$APP2/.env.local")"

# A value with a line break cannot be written to the line-oriented env file:
# the run dies before writing, the live env is untouched, and the rejected
# value (it could be a secret) is not echoed.
cp "$APP2/.env.local" "$T/env2.before"
if run_boot "$APP2" "$T/p2" AUTH_BOOTSTRAP_COOKIE_SECURE=n AUTH_BOOTSTRAP_BRAND_NAME=$'Fine\nAUTH_LOGIN_MODE=magic' >"$T/bootstrap3.log" 2>&1; then bad "bootstrap accepted a brand with a line break"; else ok "bootstrap refuses a value with a line break"; fi
grep -q 'BRAND_ANSWER contains a line break' "$T/bootstrap3.log" && ok "the refusal names the setting" || bad "no refusal message: $(tail -3 "$T/bootstrap3.log")"
grep -q 'Fine' "$T/bootstrap3.log" && bad "the rejected value was echoed" || ok "the rejected value was not echoed"
cmp -s "$APP2/.env.local" "$T/env2.before" && ok "live env untouched after the refusal" || bad "live env changed after the refusal"
[[ -z "$(ls "$APP2"/.env.local.new.* 2>/dev/null)" ]] && ok "no candidate env left behind" || bad "candidate env left behind"
# The pre-flight checks the candidate env, not the settings this shell
# exported from the previous env file (the server lets the process
# environment shadow the file): a re-run with a new hostname must report it.
if run_boot "$APP2" "$T/p2" AUTH_BOOTSTRAP_HOSTNAME=auth.northwind.test AUTH_BOOTSTRAP_COOKIE_SECURE=y >"$T/bootstrap5.log" 2>&1; then ok "bootstrap re-run with a new hostname succeeded"; else bad "re-run with a new hostname failed"; tail -8 "$T/bootstrap5.log"; fi
grep -q 'configuration OK (hostname=auth.northwind.test,' "$T/bootstrap5.log" && ok "pre-flight validated the candidate env, not the exported old one" || bad "pre-flight line: $(grep 'configuration OK' "$T/bootstrap5.log")"
grep -q '^AUTH_HOSTNAME="auth.northwind.test"' "$APP2/.env.local" && ok "new hostname written" || bad "hostname not written"
# Put the hostname back so the checks below compare against a known file.
run_boot "$APP2" "$T/p2" AUTH_BOOTSTRAP_HOSTNAME=localhost AUTH_BOOTSTRAP_COOKIE_SECURE=n >"$T/bootstrap6.log" 2>&1 || bad "restoring localhost failed"
cp "$APP2/.env.local" "$T/env2.before"
# A failure in the middle of the swap (here: the second binary cannot be
# replaced) puts the previous env file and binaries back, so the box is not
# left with a new env beside half-replaced binaries.
echo "previous-build-marker" >> "$APP2/bin/auth-server"
cp "$APP2/.env.local" "$T/env2.swap"
mkdir -p "$T/tmp7"
if run_boot "$APP2" "$T/p2" LT_FAIL_INSTALL="$APP2/bin/auth-admin" TMPDIR="$T/tmp7" AUTH_BOOTSTRAP_HOSTNAME=auth.northwind.test AUTH_BOOTSTRAP_COOKIE_SECURE=y >"$T/bootstrap7.log" 2>&1; then bad "bootstrap reported success with an unreplaceable binary"; else ok "bootstrap fails when a binary cannot be replaced"; fi
grep -q 'install stub: refusing' "$T/bootstrap7.log" && ok "the failure was the second binary's install" || bad "failure elsewhere: $(grep -v '^$' "$T/bootstrap7.log" | tail -3)"
grep -q 'previous env file and binaries were put back' "$T/bootstrap7.log" && ok "the swap failure reports the restore" || bad "no restore message: $(tail -4 "$T/bootstrap7.log")"
cmp -s "$APP2/.env.local" "$T/env2.swap" && ok "live env put back after the mid-swap failure" || bad "live env differs after the mid-swap failure"
grep -q "previous-build-marker" "$APP2/bin/auth-server" && ok "previous auth-server put back after the mid-swap failure" || bad "auth-server was left replaced"
[[ "$(owner_mode "$APP2/.env.local")" == "root:$APP_USER 640" && "$(owner_mode "$APP2/bin/auth-server")" == "root:root 755" ]] && ok "restored files keep the layout's ownership" || bad "restored ownership $(owner_mode "$APP2/.env.local") $(owner_mode "$APP2/bin/auth-server")"
[[ -z "$(ls -A "$T/tmp7")" ]] && ok "snapshot and staging removed after a successful restore (no secrets left in TMPDIR)" || bad "left in TMPDIR: $(ls -A "$T/tmp7" | tr '\n' ' ')"
# When the restore itself fails, the snapshot (the only copy of the previous
# env) is kept root-only and named, instead of being removed. Here the env is
# swapped, the first binary's install is refused, and the env's restore is
# refused too. The brand differs so that the env file does: two runs in the
# same second would otherwise write the same bytes, with nothing to restore.
mkdir -p "$T/tmp9"; rm -f "$T/stub/second.count"
if run_boot "$APP2" "$T/p2" LT_FAIL_INSTALL="$APP2/bin/auth-server" LT_FAIL_INSTALL_SECOND="$APP2/.env.local" TMPDIR="$T/tmp9" AUTH_BOOTSTRAP_BRAND_NAME=Other AUTH_BOOTSTRAP_HOSTNAME=localhost AUTH_BOOTSTRAP_COOKIE_SECURE=n >"$T/bootstrap9.log" 2>&1; then bad "bootstrap reported success when nothing could be installed"; else ok "bootstrap fails when nothing can be installed"; fi
grep -q 'could not put .*\.env\.local back' "$T/bootstrap9.log" && ok "the failed restore is reported" || bad "no failed-restore message: $(grep -v '^$' "$T/bootstrap9.log" | tail -4)"
kept_snap="$(sed 's/\x1b\[[0-9;]*m//g' "$T/bootstrap9.log" | sed -n 's/.*previous files are kept in \([^ ]*\) .*/\1/p' | tail -1)"
[[ -n "$kept_snap" && -d "$kept_snap" && "$(owner_mode "$kept_snap")" == "root:root 700" ]] && ok "snapshot kept root-only and named: $kept_snap" || bad "snapshot not kept or not named (got '$kept_snap')"
[[ -n "$kept_snap" ]] && cmp -s "$kept_snap/env" "$T/env2.swap" && ok "kept snapshot holds the previous env byte for byte" || bad "kept snapshot env differs or missing"
[[ -n "$kept_snap" ]] && [[ -f "$kept_snap/auth-server" && -f "$kept_snap/auth-admin" ]] && ok "kept snapshot holds both previous binaries" || bad "kept snapshot binaries missing"
! cmp -s "$APP2/.env.local" "$T/env2.swap" && ok "live env is the one the failed restore could not replace" || bad "live env unexpectedly restored"
grep -q "previous-build-marker" "$APP2/bin/auth-server" && ok "unchanged auth-server was left alone (no needless reinstall)" || bad "auth-server changed"
# The operator's manual step, as the message says: put the env back, remove the snapshot.
install -o root -g "$APP_USER" -m 0640 "$kept_snap/env" "$APP2/.env.local"; rm -rf "$kept_snap" "$T/tmp9"; rm -f "$T/stub/second.count"
cmp -s "$APP2/.env.local" "$T/env2.swap" && ok "env put back by hand from the kept snapshot" || bad "manual restore failed"
# The same failure on a fresh box removes the files this run created, so
# the next attempt starts clean instead of finding a half install.
APP3="$T/app3"
if run_boot "$APP3" "$T/p3" LT_FAIL_INSTALL="$APP3/bin/auth-admin" AUTH_BOOTSTRAP_HOSTNAME=localhost AUTH_BOOTSTRAP_LOGIN_MODE=password AUTH_BOOTSTRAP_COOKIE_SECURE=n >"$T/bootstrap8.log" 2>&1; then bad "fresh bootstrap reported success with an unreplaceable binary"; else ok "fresh bootstrap fails when a binary cannot be installed"; fi
grep -q 'files this run created were removed again' "$T/bootstrap8.log" && ok "the fresh failure reports the removal" || bad "no removal message: $(grep -v '^$' "$T/bootstrap8.log" | tail -3)"
[[ ! -e "$APP3/.env.local" && ! -e "$APP3/bin/auth-server" && ! -e "$APP3/bin/auth-admin" && ! -e "$APP3/release.json" ]] && ok "fresh box left without env or binaries after the failure" || bad "fresh box kept: $(ls "$APP3/.env.local" "$APP3"/bin 2>/dev/null | tr '\n' ' ')"
[[ ! -e "$T/p3/bin/auth" && ! -e "$T/p3/lib/auth" ]] && ok "no CLI installed on the failed fresh box" || bad "CLI installed despite the failure"
# Only the loopback literal and localhost are local HTTP; a malformed
# 127.x address is not a hostname at all.
if run_boot "$APP2" "$T/p2" AUTH_BOOTSTRAP_HOSTNAME=127.999.999.999 AUTH_BOOTSTRAP_COOKIE_SECURE=n >"$T/bootstrap4.log" 2>&1; then bad "bootstrap accepted 127.999.999.999 as a hostname"; else ok "bootstrap rejects 127.999.999.999"; fi
cmp -s "$APP2/.env.local" "$T/env2.before" && ok "live env untouched after the bad hostname" || bad "live env changed after the bad hostname"

check diff -r "$T/operator" "$T/p2/lib/auth"
[[ "$(sed -n 's/^  "tag": "\(.*\)",$/\1/p' "$APP2/release.json")" == "$R1" ]] && ok "bootstrap records the installed release" || bad "bootstrap release.json"
if run_boot "$APP2" "$T/p2" AUTH_BOOTSTRAP_COOKIE_SECURE=n -- --tag v2026.04.10.1 >"$T/bootstrap10.log" 2>&1; then bad "bootstrap downgraded an install"; else ok "bootstrap refuses an older release"; fi
grep -q "older than the deployed $R1" "$T/bootstrap10.log" && ok "and points at auth update --allow-downgrade" || bad "bootstrap: $(tail -2 "$T/bootstrap10.log")"
if [[ -n "$OLD" ]]; then
  if run_boot "$T/app5" "$T/p5" AUTH_BOOTSTRAP_HOSTNAME=localhost AUTH_BOOTSTRAP_LOGIN_MODE=password AUTH_BOOTSTRAP_COOKIE_SECURE=n -- --tag "$R0" >"$T/bootstrap11.log" 2>&1; then bad "bootstrap installed a release without operator files"; else ok "bootstrap refuses a release without operator files"; fi
  grep -q 'predates binary-only installs' "$T/bootstrap11.log" && ok "and says why" || bad "bootstrap: $(tail -2 "$T/bootstrap11.log")"
fi
check no_misuse

# ── 8. the hand-over from an update.sh that used a source checkout ─────
if [[ -z "$OLD" ]]; then
  echo "skipped: $LEGACY_REF is not in this clone (no hand-over test)"
else
  section "first update of a box with a source checkout"
  "$T/stub/systemctl" stop
  # The box as $R0 left it: a root-owned install with the source synced in,
  # the wrapper of that time and a checkout of the repository.
  APP="$T/app-legacy"; SYSTEMD="$T/systemd-legacy"; BIN="$T/legacy/bin"; LIBD="$T/legacy/lib/auth"
  printf '%s' "$APP" > "$T/stub/app"
  mkdir -p "$APP" "$SYSTEMD" "$BIN" "$LIBD/lib"
  cp -a "$OLD/." "$APP/"; mkdir -p "$APP/bin" "$APP/data"
  install -m 0755 "$MIRROR/download/$R0/auth-server-linux-$arch" "$APP/bin/auth-server"
  install -m 0755 "$MIRROR/download/$R0/auth-admin-linux-$arch" "$APP/bin/auth-admin"
  install -m 0755 "$OLD/deploy/auth-cli" "$BIN/auth"
  install -m 0755 "$OLD/scripts/doctor.sh" "$LIBD/doctor.sh"; install -m 0644 "$OLD/scripts/lib/envfile.sh" "$LIBD/lib/envfile.sh"
  install -m 0644 "$OLD/deploy/auth-server.service" "$OLD/deploy/auth.target" "$SYSTEMD/"
  write_env "$APP/.env.local"; chown root:"$APP_USER" "$APP/.env.local"; chmod 0640 "$APP/.env.local"
  chown "$APP_USER:$APP_USER" "$APP/data"; chmod 0700 "$APP/data"
  # Its checkout: $R0, with $R1 (this tree) as the next release on main.
  ORIGIN="$T/auth-origin.git"; git init -q --bare -b main "$ORIGIN"
  LSRC="$T/auth-src"; cp -a "$OLD" "$LSRC"
  g() { git -C "$LSRC" -c user.email=t@example.com -c user.name=t "$@"; }
  git init -q -b main "$LSRC"; g add -A; g commit -qm "$R0"; g tag "$R0"; g remote add origin "$ORIGIN"
  g push -q origin main "$R0"
  find "$LSRC" -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} +
  cp -a "$SRC/." "$LSRC/"; g add -A; g commit -qm "$R1"; g tag "$R1"; g push -q origin main "$R1"
  # The manifest names the tagged commit, which the old script checks.
  publish "$R0" "$OLD" "$(g rev-parse "$R0")"; publish "$R1" "$SRC" "$(g rev-parse "$R1")"
  rm -rf "$REL_CACHE/releases"; latest "$R1"
  g reset -q --hard "$R0"; g tag -d "$R1" >/dev/null; chmod -R go-w "$LSRC"
  # Real git: that script needs it, and only it.
  mv "$T/stub/git" "$T/git-stub"; mv "$T/stub/rsync" "$T/rsync-stub"
  mkdir -p "$CACHE"
  legacy_update() { UPDATE_SH="$1" run_update SRC_DIR="$LSRC" "${@:2}"; }

  # A failed first try says how to go on: the old script would find its
  # checkout already moved and stop.
  R1_SERVER="$(sha_of "$MIRROR/download/$R1/auth-server-linux-$arch")"
  if legacy_update "$APP/scripts/update.sh" LT_FAIL_START="$R1_SERVER" >"$T/hop1.log" 2>&1; then bad "a failing first upgrade reported success"; else ok "a failing first upgrade exits non-zero"; fi
  grep -q 'the service is healthy on them' "$T/hop1.log" && ok "it rolls back to the old release" || bad "hop1: $(tail -4 "$T/hop1.log")"
  grep -q "sudo bash $LSRC/scripts/update.sh" "$T/hop1.log" && ok "and prints the command that retries it" || bad "no retry hint: $(tail -3 "$T/hop1.log")"
  [[ -f "$APP/scripts/update.sh" && ! -e "$APP/release.json" ]] && cmp -s "$BIN/auth" "$OLD/deploy/auth-cli" && cmp -s "$LIBD/doctor.sh" "$OLD/scripts/doctor.sh" && ok "the old wrapper and the scripts it needs are still there" || bad "the old install is not whole after the rollback"
  # That command; from here on no git.
  mv "$T/git-stub" "$T/stub/git"
  if UPDATE_SH="$LSRC/scripts/update.sh" run_update >"$T/hop2.log" 2>&1; then ok "the retry succeeds"; else bad "retry failed"; tail -20 "$T/hop2.log"; fi
  check on_release "$R1" "$SRC"

  # And the ordinary case: one `auth update` started by the old script.
  "$T/stub/systemctl" stop
  mv "$T/stub/git" "$T/git-stub"
  rm -rf "${LIBD:?}" "$APP/release.json"; mkdir -p "$LIBD/lib"; rm -rf "${APP:?}/bin"; cp -a "$OLD/." "$APP/"; mkdir -p "$APP/bin"
  install -m 0755 "$MIRROR/download/$R0/auth-server-linux-$arch" "$APP/bin/auth-server"
  install -m 0755 "$MIRROR/download/$R0/auth-admin-linux-$arch" "$APP/bin/auth-admin"
  install -m 0755 "$OLD/deploy/auth-cli" "$BIN/auth"
  g reset -q --hard "$R0"; chmod -R go-w "$LSRC"
  if legacy_update "$APP/scripts/update.sh" >"$T/hop3.log" 2>&1; then ok "one auth update moves the box to binary-only"; else bad "first upgrade failed"; tail -20 "$T/hop3.log"; fi
  check on_release "$R1" "$SRC"
  check layout_ok
  check healthy
  [[ "$(ls -A "$APP" | tr '\n' ' ')" == ".env.local bin data release.json " ]] && ok "the source copy is gone from APP_DIR" || bad "APP_DIR holds: $(ls -A "$APP" | tr '\n' ' ')"
  # The checkout can go: the next update needs neither it nor git.
  mv "$T/git-stub" "$T/stub/git"; mv "$T/rsync-stub" "$T/stub/rsync"; rm -rf "$LSRC"
  latest "$R2"
  if run_update >"$T/hop4.log" 2>&1; then ok "the next update works without the checkout"; else bad "update without the checkout failed"; tail -20 "$T/hop4.log"; fi
  check on_release "$R2" "$SRC2"
  check healthy
  check no_misuse
fi

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[[ "$fail" -eq 0 ]]
