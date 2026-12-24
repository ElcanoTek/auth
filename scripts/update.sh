#!/usr/bin/env bash
# scripts/update.sh — in-place upgrade for an existing /opt/auth install.
#
# Installs a signed CI release, and nothing else: it finds the newest published
# release of ElcanoTek/auth on GitHub (or the one --tag names), downloads
# auth-server and auth-admin and verifies them (cosign keyless Sigstore
# signature by the release workflow on main, SHA256SUMS, release.json), checks
# the new binary against the live .env.local in a staging directory, snapshots
# the live install + SQLite DB, swaps, restarts, and verifies /healthz (rolling
# back automatically if unhealthy). The operator files (this script, the `auth`
# command, the systemd units) come out of the verified auth-admin. The box
# needs no source checkout, no git, no Go and no GitHub credential.
#
# Invoked by `auth update`; installed as /usr/local/lib/auth/update.sh.
#
# Flags / env overrides:
#   --tag <vYYYY.MM.DD.N>  install a specific release (env AUTH_UPDATE_TAG)
#   --allow-downgrade      let --tag install an older release than the deployed
#                          one (env AUTH_UPDATE_ALLOW_DOWNGRADE=1)
#   --yes / -y             skip the confirm prompt (env AUTH_UPDATE_YES=1)
#   GITHUB_TOKEN, GH_TOKEN optional; only raises GitHub's API rate limit
#   APP_DIR                where auth is installed (default: /opt/auth)

set -euo pipefail

APP_DIR="${APP_DIR:-/opt/auth}"

APP_USER="${APP_USER:-auth}"
SYSTEMD_DIR="${SYSTEMD_DIR:-/etc/systemd/system}" # overridable for tests
CLI_BIN="${CLI_BIN:-/usr/local/bin/auth}"         # overridable for tests
MOTD_FILE="${MOTD_FILE:-/etc/motd}"               # overridable for tests
LOCK_FILE="${LOCK_FILE:-/run/auth-update.lock}"   # overridable for tests
LEGACY_SRC="/opt/auth-src"

RELEASE_TAG="${AUTH_UPDATE_TAG:-}"
ALLOW_DOWNGRADE="${AUTH_UPDATE_ALLOW_DOWNGRADE:-0}"
ASSUME_YES="${AUTH_UPDATE_YES:-0}"
# Set by the update.sh of a box that still had a source checkout: it moved the
# checkout to the release and handed over to this script in it, once.
HANDOVER="${AUTH_UPDATE_REEXEC:-0}"

no_source_build() {
  echo "error: $1 is gone: Auth installs signed CI releases only and never builds on the box." >&2
  if [[ "$HANDOVER" == "1" ]]; then
    # The old script has moved its checkout and would find nothing to update.
    echo "  Go on with: sudo bash ${BASH_SOURCE[0]}" >&2
    exit 1
  fi
  echo "  Newest release:  sudo auth update" >&2
  echo "  Another release: sudo auth update --tag vYYYY.MM.DD.N [--allow-downgrade]" >&2
  exit 1
}
[[ "${AUTH_FROM_SOURCE:-0}" != "1" && "${AUTH_UPDATE_FROM_SOURCE:-0}" != "1" ]] || no_source_build AUTH_FROM_SOURCE
[[ "${AUTH_UPDATE_NO_PULL:-0}" != "1" ]] || no_source_build AUTH_UPDATE_NO_PULL

while [[ $# -gt 0 ]]; do
  case "$1" in
    --tag)               shift; [[ $# -gt 0 ]] || { echo "error: --tag requires a release tag" >&2; exit 1; }; RELEASE_TAG="$1" ;;
    --tag=*)             RELEASE_TAG="${1#*=}" ;;
    --allow-downgrade)   ALLOW_DOWNGRADE=1 ;;
    --yes|-y)            ASSUME_YES=1 ;;
    --artifact)          ;; # the only mode; accepted from older habits
    --from-source|--no-pull|--branch|--branch=*) no_source_build "${1%%=*}" ;;
    -h|--help)
      sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1 (try --help)" >&2
      exit 1
      ;;
  esac
  shift
done

if [[ -t 1 && "${TERM:-}" != "dumb" ]]; then
  c_reset=$'\033[0m' c_dim=$'\033[2m' c_red=$'\033[0;31m'
  c_green=$'\033[0;32m' c_yellow=$'\033[0;33m' c_cyan=$'\033[0;36m' c_bold=$'\033[1m'
else
  c_reset='' c_dim='' c_red='' c_green='' c_yellow='' c_cyan='' c_bold=''
fi

say()  { printf '%s\n' "$*"; }
step() { printf '\n%s▸ %s%s\n' "$c_bold" "$*" "$c_reset"; }
ok()   { printf '%s✓ %s%s\n' "$c_green" "$*" "$c_reset"; }
warn() { printf '%s! %s%s\n' "$c_yellow" "$*" "$c_reset" >&2; }
info() { printf '%s» %s%s\n' "$c_dim" "$*" "$c_reset"; }
die()  { printf '%s✗ %s%s\n' "$c_red" "$*" "$c_reset" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run as root: sudo auth update"

# Serialize against another in-flight update. Two concurrent runs race the
# same APP_DIR/units: run 2 would snapshot the half-applied state of run 1,
# so a later rollback would restore the WRONG (new) binary while reporting a
# clean rollback. Non-blocking — fail fast rather than queue behind a long run.
# The fd stays open for the script's lifetime (a hand-over from an older
# update.sh inherits it: AUTH_UPDATE_LOCK_HELD=1); the lock auto-releases on exit.
if [[ "${AUTH_UPDATE_LOCK_HELD:-0}" != "1" ]]; then
  exec 9>"$LOCK_FILE" || die "cannot open lock file $LOCK_FILE"
  flock -n 9 || die "another 'auth update' is already running — refusing to run concurrently"
fi

[[ -d "$APP_DIR" ]] || die "no existing install at $APP_DIR (did you skip bootstrap?)"

# ── trust this script's own directory before root sources from it ─────
# lib/*.sh and cosign.lock sit beside this script: in /usr/local/lib/auth, or
# in the old source checkout for the one hand-over. That directory must be
# root's alone, with no ancestor or file owned by the service user or
# writable by group or others.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
require_trusted_scripts() {
  local p="$SCRIPT_DIR" owner mode stray
  while :; do
    read -r owner mode < <(stat -c '%U %a' "$p") || die "cannot stat $p"
    [[ "$owner" == "root" ]] || die "$p is owned by $owner; root must own it (chown -R root:root)"
    [[ "$((8#$mode & 8#022))" -eq 0 ]] || die "$p is writable by group or others; it must be root's alone"
    [[ "$p" == "/" ]] && break
    p="$(dirname "$p")"
  done
  stray="$(find "$SCRIPT_DIR" \( ! -user root -o -perm -g+w -o -perm -o+w -o -type l \) -print -quit)"
  [[ -z "$stray" ]] || die "$stray is not root's, is writable by group/others, or is a symlink; fix $SCRIPT_DIR first (chown -R root:root, chmod -R go-w, remove links)"
}
require_trusted_scripts
# shellcheck disable=SC1091
. "$SCRIPT_DIR/lib/layout.sh"
# shellcheck disable=SC1091
. "$SCRIPT_DIR/lib/release.sh"

[[ -z "$RELEASE_TAG" ]] || auth_release_is_tag "$RELEASE_TAG" \
  || die "--tag must be a release tag like v2026.11.07.1, got: ${RELEASE_TAG}"

# env_value KEY prints the effective value of a setting in .env.local: the
# last occurrence wins, as it does for the server; whitespace around the key
# and value, a quoted value and a trailing comment are all tolerated.
env_value() {
  local v
  v="$(KEY="$1" awk '
    index($0, "=") && $0 ~ ("^[[:space:]]*" ENVIRON["KEY"] "[[:space:]]*=") { v = $0; sub(/^[^=]*=/, "", v); last = v }
    END { print last }' "$APP_DIR/.env.local" 2>/dev/null)"
  env_unquote "$v"
}

# wait_healthy polls /healthz for ~10s. 0 = the server answered, 1 = never did.
# The listen address comes from .env.local (default 127.0.0.1:9000); a box
# on another port must not be judged unhealthy and rolled back for it.
health_addr() {
  local addr host port
  addr="$(env_value AUTH_ADDR)"
  addr="${addr:-127.0.0.1:9000}"
  # A wildcard or empty listen host is probed on loopback, same port.
  port="${addr##*:}"
  host="${addr%:*}"
  case "$host" in
    ""|"0.0.0.0"|"[::]"|"::"|"*") host="127.0.0.1" ;;
  esac
  printf '%s:%s' "$host" "$port"
}
wait_healthy() {
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    if curl -fsS "http://$(health_addr)/healthz" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  return 1
}

# The database lives where the server was told (AUTH_DATA_DIR, default
# $APP_DIR/data; a relative value is relative to $APP_DIR); the library
# prunes it from the ownership pass by this name.
DATA_DIR="$(env_value AUTH_DATA_DIR)"
DATA_DIR="${DATA_DIR:-$APP_DIR/data}"
[[ "$DATA_DIR" == /* ]] || DATA_DIR="$APP_DIR/$DATA_DIR"
layout_require_data_dir

# host_upkeep OPERATOR_DIR runs on every path that ends with a healthy
# service, including "nothing to update": it keeps the operator files and the
# login banner those of the deployed release (boxes bootstrapped before the
# banner existed kept the image's), and removes what older versions left under
# $APP_DIR. A failure here is reported, never fatal. OPERATOR_DIR is empty for
# a release that carries no operator files.
host_upkeep() {
  local from="$1" motd
  if [[ -n "$from" ]] && ! layout_operator_current "$from"; then
    if layout_install_operator "$from"; then
      ok "operator files refreshed: $CLI_BIN, $LIB_DIR"
    else
      warn "could not refresh $CLI_BIN and $LIB_DIR"
    fi
  fi
  motd="$from/deploy/motd"
  if [[ -n "$from" ]] && ! cmp -s "$motd" "$MOTD_FILE"; then
    if install -m 0644 "$motd" "$MOTD_FILE"; then
      ok "motd installed/refreshed"
    else
      warn "could not install $MOTD_FILE"
    fi
  fi
  layout_purge_legacy || warn "could not remove the old source copy from $APP_DIR"
  if [[ -e "$LEGACY_SRC" ]]; then
    info "$LEGACY_SRC is no longer used by anything; remove it: sudo rm -rf $LEGACY_SRC"
  fi
  return 0
}

STAGING="$(mktemp -d)"
BACKUP=""
bundle_before=""
bundle_after=""

# The client branding bundle, if .env.local names one. Its commit before this
# run is remembered so every failure path can put it back: a bundle the new
# (or current) binary refuses would otherwise defeat the binary rollback,
# because the restored binary would refuse the same bundle. This is the only
# use of git, and only on a box whose bundle is a git checkout.
bundle_dir="$(sed -n 's/^[[:space:]]*AUTH_CLIENT_CONFIG_DIR[[:space:]]*=[[:space:]]*"\{0,1\}\([^"]*\)"\{0,1\}.*/\1/p' "$APP_DIR/.env.local" 2>/dev/null | tail -n1)"
bundle_git() { layout_bundle_git "$bundle_dir" "$@"; }
# restore_bundle puts the checkout back on its pre-update commit. It reports
# truthfully: bundle_after only changes when the reset succeeded, so a failed
# reset can be retried and is never described as done. Armed as an EXIT trap
# before the pull can advance the bundle, so a cancelled or failed update of
# any kind cannot leave a bundle the binary has not accepted.
update_succeeded=0
restore_bundle() {
  if [[ -n "$bundle_before" && "$bundle_before" != "$bundle_after" ]]; then
    if bundle_git reset --hard --quiet "$bundle_before" 2>/dev/null; then
      warn "client bundle reset to ${bundle_before:0:12}"
      bundle_after="$bundle_before"
    else
      warn "could not reset the client bundle to ${bundle_before:0:12} — check $bundle_dir"
      return 1
    fi
  fi
}
restore_bundle_on_exit() {
  [[ "$update_succeeded" == "1" ]] || restore_bundle || true
}
# The restore runs first: a cleanup failure under set -e must never prevent
# it, and the cleanups themselves are best effort.
cleanup_on_exit() {
  restore_bundle_on_exit
  rm -rf "$STAGING" || true
  [[ -z "$BACKUP" ]] || rm -rf "$BACKUP" || true
  if [[ "$HANDOVER" == "1" && "$update_succeeded" != "1" ]]; then
    # The old wrapper compares checkouts, sees nothing new, and would not retry.
    warn "to retry this first upgrade: sudo bash $SCRIPT_DIR/update.sh"
  fi
}
trap cleanup_on_exit EXIT

has_git_bundle=0
if [[ -n "$bundle_dir" ]]; then
  # Checked on canonical paths so a symlinked or relative spelling cannot
  # slip by.
  bundle_canon="$(readlink -f -- "$bundle_dir" 2>/dev/null || printf '%s' "$bundle_dir")"
  app_canon="$(readlink -f -- "$APP_DIR" 2>/dev/null || printf '%s' "$APP_DIR")"
  case "$bundle_canon/" in
    "$app_canon"/*) die "AUTH_CLIENT_CONFIG_DIR=$bundle_dir is inside $APP_DIR, which holds only the installation; move the bundle (bootstrap uses ${APP_DIR}-client) and fix .env.local before updating" ;;
  esac
  if [[ -d "$bundle_dir/.git" ]]; then
    if command -v git >/dev/null 2>&1; then
      has_git_bundle=1
    else
      warn "git is not installed, so the client bundle at $bundle_dir is not updated (dnf install git)"
    fi
  fi
fi
if [[ "$has_git_bundle" == "1" ]]; then
  if [[ "$HANDOVER" == "1" ]]; then
    bundle_before="${AUTH_BUNDLE_BEFORE:-$(bundle_git rev-parse HEAD 2>/dev/null || echo '')}"
    bundle_after="${AUTH_BUNDLE_AFTER:-$bundle_before}"
  else
    # A checkout the service user could write (previous layout) is re-cloned
    # from its remote before root runs any git command in it.
    layout_bundle_migrate "$bundle_dir" || die "could not migrate the client bundle at $bundle_dir"
    bundle_before="$(bundle_git rev-parse HEAD 2>/dev/null || echo '')"
    bundle_after="$bundle_before"
  fi
fi

# ── 1. which release ─────────────────────────────────────────────────
step "1/4  Finding the release"

deployed_tag="$(layout_deployed_tag)"
if [[ -z "$RELEASE_TAG" ]]; then
  RELEASE_TAG="$(auth_release_latest_tag)" \
    || die "could not query the latest release from GitHub — retry, or name one: sudo auth update --tag vYYYY.MM.DD.N"
fi
unset GITHUB_TOKEN GH_TOKEN # nothing below needs them
if [[ -z "$deployed_tag" ]]; then
  warn "cannot tell which release is deployed (no $APP_DIR/release.json); installing ${RELEASE_TAG}"
elif [[ "$ALLOW_DOWNGRADE" != "1" ]] && auth_release_older "$RELEASE_TAG" "$deployed_tag"; then
  die "release ${RELEASE_TAG} is older than the deployed ${deployed_tag} — pass --allow-downgrade to roll back"
fi
ok "release ${RELEASE_TAG} (deployed: ${deployed_tag:-unknown})"

# ── 1b. client branding bundle ───────────────────────────────────────
# AUTH_CLIENT_CONFIG_DIR (from .env.local) may be a git checkout of the
# client's bundle; keep it current so a branding change lands with the
# update. A bundle that will not fast-forward is reported, not fatal, and
# the previous checkout stays in use. The checkout lives outside $APP_DIR
# (bootstrap puts it at ${APP_DIR}-client) so the swap below never touches it.
if [[ "$has_git_bundle" == "1" && "$HANDOVER" != "1" ]]; then
  if bundle_git pull --ff-only --quiet 2>/dev/null; then
    bundle_after="$(bundle_git rev-parse HEAD 2>/dev/null || echo "$bundle_before")"
    layout_bundle "$bundle_dir"
    if [[ "$bundle_before" == "$bundle_after" ]]; then
      ok "client bundle already current at ${bundle_after:0:12}"
    else
      ok "client bundle updated ${bundle_before:0:12} → ${bundle_after:0:12}"
    fi
  else
    warn "client bundle at $bundle_dir did not fast-forward; keeping ${bundle_before:0:12}"
  fi
fi

# check_config BINARY: BINARY accepts the live configuration and bundle.
# env -i: the check must see only the env file, as the unit's ExecStart gives
# the server; an AUTH_* variable in the operator's shell would otherwise
# shadow the file.
check_config() {
  runuser -u "$APP_USER" -- env -i PATH="$PATH" HOME=/ "$1" -check-config -env "$APP_DIR/.env.local" >/dev/null 2>&1
}

# "Already deployed" means the signed manifest names this release and both
# binaries are still the ones it lists; anything else is installed again.
if [[ "$RELEASE_TAG" == "$deployed_tag" ]] && layout_binaries_intact; then
  layout_apply
  operator="$STAGING/operator"
  if ! env -i PATH="$PATH" "$APP_DIR/bin/auth-admin" extract-deploy "$operator" >/dev/null 2>&1; then
    operator=""
  fi
  if [[ "$bundle_before" != "$bundle_after" ]]; then
    # Branding-only change: the binary is current, the bundle is not. Prove
    # the current binary accepts the new bundle, then restart onto it. If
    # it does not, put the bundle back and leave the service untouched.
    say
    step "Applying client bundle ${bundle_before:0:12} → ${bundle_after:0:12}"
    if ! check_config "$APP_DIR/bin/auth-server"; then
      die "the updated client bundle fails validation (run: sudo runuser -u $APP_USER -- $APP_DIR/bin/auth-server -check-config -env $APP_DIR/.env.local); service untouched, bundle being reset"
    fi
    systemctl restart auth-server.service 9>&- || true
    if wait_healthy; then
      update_succeeded=1
      ok "auth-server restarted on bundle ${bundle_after:0:12}"
      host_upkeep "$operator"
      exit 0
    fi
    restore_bundle || true
    systemctl restart auth-server.service 9>&- || true
    wait_healthy && die "auth-server did not come up on the new bundle; reset to ${bundle_before:0:12} and healthy again"
    die "auth-server did not come up on the new bundle AND is unhealthy after the reset — manual recovery needed: journalctl -u auth-server -n 50"
  fi
  update_succeeded=1
  ok "already on ${RELEASE_TAG} — nothing to update"
  host_upkeep "$operator"
  exit 0
fi

if [[ -n "$deployed_tag" && "$deployed_tag" != "$RELEASE_TAG" ]]; then
  info "changes: https://github.com/${AUTH_RELEASE_REPO}/compare/${deployed_tag}...${RELEASE_TAG}"
fi
if [[ "$ASSUME_YES" != "1" ]]; then
  printf '%s?%s Install %s%s%s over %s? %s(y/N)%s ' \
    "$c_cyan" "$c_reset" "$c_bold" "$RELEASE_TAG" "$c_reset" "${deployed_tag:-the current install}" "$c_dim" "$c_reset"
  read -r answer || answer=""   # EOF (non-interactive stdin) reads as a cancel
  if [[ "${answer,,}" != "y" && "${answer,,}" != "yes" ]]; then
    warn "cancelled"
    exit 1
  fi
fi

# ── 2. stage the release ─────────────────────────────────────────────
step "2/4  Downloading and verifying signed release ${RELEASE_TAG} (staging)"

# Verified signed release binaries (from GitHub, or from the local release
# cache if pruned there) and the operator files they carry, in a root-owned
# staging directory.
OPERATOR="$STAGING/operator"
stage_rc=0
layout_stage_release "$STAGING" "$RELEASE_TAG" || stage_rc=$?
case "$stage_rc" in
  0) ;;
  3)
    # Only a rollback can meet one: keep the tooling and units that are here.
    [[ "$ALLOW_DOWNGRADE" == "1" && -f "$LIB_DIR/update.sh" ]] \
      || die "release ${RELEASE_TAG} predates binary-only installs and carries no operator files; nothing was changed"
    OPERATOR=""
    warn "release ${RELEASE_TAG} predates binary-only installs: only its binaries are installed; $CLI_BIN, $LIB_DIR and the systemd units stay as they are" ;;
  *) die "release ${RELEASE_TAG} could not be verified and staged — nothing was changed" ;;
esac
ok "signed release ${RELEASE_TAG} verified and staged"

# Apply the ownership model to the current install before anything here is
# executed against it.
layout_apply

# The new binary must accept the live configuration and client bundle before
# anything is swapped. A refusal here costs nothing: the service is still
# running on the old build, and the bundle goes back to where it was.
if ! check_config "$STAGING/bin/auth-server"; then
  # Said here: the staged binary is gone once this script exits.
  runuser -u "$APP_USER" -- env -i PATH="$PATH" HOME=/ "$STAGING/bin/auth-server" -check-config -env "$APP_DIR/.env.local" 2>&1 | tail -n 3 >&2 || true
  die "release ${RELEASE_TAG} refuses the live configuration (above); nothing was swapped, bundle being reset"
fi
ok "new build accepts the live configuration and client bundle"

# ── 3. swap + restart ────────────────────────────────────────────────
step "3/4  Swapping in and restarting"

# Snapshot the live binaries AND the installed unit/CLI files first, so step 4
# can roll the WHOLE deploy back (not just the binary) if the new build doesn't
# come up healthy — otherwise a new unit file could be left paired with a
# rolled-back old binary. Refuse to proceed unless EVERY piece we'd need to
# restore is present: a partial snapshot would silently roll back to a mismatch.
BACKUP="$(mktemp -d)"
[[ -x "$APP_DIR/bin/auth-server" && -x "$APP_DIR/bin/auth-admin" \
   && -f "$SYSTEMD_DIR/auth-server.service" && -f "$SYSTEMD_DIR/auth.target" && -f "$CLI_BIN" ]] \
  || die "current install is missing a binary/unit/CLI under $APP_DIR or $SYSTEMD_DIR — refusing to update a partial install (rollback snapshot would be incomplete)"
# These copies are deliberately NOT `|| true`: the guard above guarantees every
# source exists, so a copy failure here is a real fault and must abort BEFORE any
# swap (service still up), never leave the rollback snapshot silently incomplete.
cp -p "$APP_DIR/bin/auth-server"         "$BACKUP/auth-server"
cp -p "$APP_DIR/bin/auth-admin"          "$BACKUP/auth-admin"
cp -p "$SYSTEMD_DIR/auth-server.service" "$BACKUP/auth-server.service"
cp -p "$SYSTEMD_DIR/auth.target"         "$BACKUP/auth.target"
cp -p "$CLI_BIN"                         "$BACKUP/auth-cli"
# Absent on a box from before binary-only installs; a rollback removes them.
if [[ -f "$APP_DIR/release.json" ]]; then cp -p "$APP_DIR/release.json" "$BACKUP/release.json"; fi
if [[ -d "$LIB_DIR" ]]; then cp -R --preserve=mode,ownership -- "$LIB_DIR" "$BACKUP/lib"; fi
# A consistent snapshot of the database from just before the swap. It is not
# restored automatically (the previous build reads a newer additive schema
# fine, and an automatic restore would drop whatever happened in between);
# the rollback message names it so an operator can choose.
# The database lives where the server was told (AUTH_DATA_DIR, default
# $APP_DIR/data; a relative value is relative to $APP_DIR). An existing
# database that cannot be snapshotted stops the update here, before any
# swap: the rollback aid the messages promise must exist.
DB_SNAPSHOT=""
if [[ -f "$DATA_DIR/state.db" ]]; then
  command -v sqlite3 >/dev/null 2>&1 || die "sqlite3 is needed to snapshot $DATA_DIR/state.db before the swap (dnf install sqlite); nothing was changed"
  install -d -m 0700 -o "$APP_USER" -g "$APP_USER" "$DATA_DIR/backups"
  DB_SNAPSHOT="$DATA_DIR/backups/pre-update-$(date +%Y%m%d%H%M%S).db"
  # As the service user: a root-run sqlite3 could leave root-owned -wal/-shm
  # files beside a database the service must keep writing.
  runuser -u "$APP_USER" -- bash -c "umask 077 && sqlite3 '$DATA_DIR/state.db' \".backup '$DB_SNAPSHOT'\"" \
    || die "could not snapshot $DATA_DIR/state.db to $DB_SNAPSHOT; nothing was changed"
  chmod 0600 "$DB_SNAPSHOT"
  info "database snapshot: $DB_SNAPSHOT"
fi

# rollback_and_die restores the snapshotted binaries + unit/CLI files, restarts,
# and exits non-zero. Used for BOTH a failed mid-swap and a started-but-unhealthy
# build. It runs when things are already broken, so every step is set -e-tolerant:
# a failure here must still reach one of the recovery die()s below, never abort
# silently with the service left stopped.
rollback_and_die() {
  warn "$1 — rolling back to ${deployed_tag:-the previous build}"
  systemctl stop auth-server.service || true
  restore_bundle || true
  install -o root -g root -m 0755 "$BACKUP/auth-server" "$APP_DIR/bin/auth-server" || true
  install -o root -g root -m 0755 "$BACKUP/auth-admin"  "$APP_DIR/bin/auth-admin"  || true
  cp -p "$BACKUP/auth-server.service" "$SYSTEMD_DIR/auth-server.service" 2>/dev/null || true
  cp -p "$BACKUP/auth.target"         "$SYSTEMD_DIR/auth.target"         2>/dev/null || true
  if [[ -d "$BACKUP/lib" ]]; then layout_install_operator "$BACKUP/lib" || true; else rm -rf "$LIB_DIR" || true; fi
  layout_install_file "$BACKUP/auth-cli" "$CLI_BIN" || true
  if [[ -f "$BACKUP/release.json" ]]; then
    layout_install_file "$BACKUP/release.json" "$APP_DIR/release.json" 0644 || true
  else
    rm -f "$APP_DIR/release.json" || true
  fi
  layout_apply || true
  systemctl daemon-reload || true
  systemctl start auth-server.service 9>&- || true
  if wait_healthy; then
    die "update aborted — the new build didn't come up; rolled back to the previous binary + units (${deployed_tag:-the previous build}) and the service is healthy on them. Investigate: journalctl -u auth-server -n 50${DB_SNAPSHOT:+; pre-update database snapshot: $DB_SNAPSHOT}"
  fi
  die "update FAILED and the rollback ALSO failed /healthz — manual recovery needed: journalctl -u auth-server -n 50"
}

# install_units: the release's systemd units, when it carries them.
install_units() {
  [[ -n "$OPERATOR" ]] || return 0
  install -m 0644 "$OPERATOR/deploy/auth-server.service" "$SYSTEMD_DIR/" &&
    install -m 0644 "$OPERATOR/deploy/auth.target" "$SYSTEMD_DIR/" &&
    layout_install_operator "$OPERATOR"
}

systemctl stop auth-server.service || true

# Swap staging into place. Any step here can fail (disk full, unit dir not
# writable, daemon-reload error); with the service already stopped, a bare
# set -e abort would leave it down with the new binary half-installed and no
# recovery. Run the whole swap as one guarded unit and roll back on any failure.
# layout_apply then migrates anything left from a previous layout in the same
# guarded unit, so the service starts on a tree that already follows the model.
if ! {
  layout_install_binaries "$STAGING" &&
  layout_apply &&
  install_units &&
  systemctl daemon-reload
}; then
  rollback_and_die "swap failed mid-install (${RELEASE_TAG})"
fi

# A failed start is NOT fatal here — the health check below catches a down
# service and triggers the rollback, exactly like a started-but-unhealthy one.
# The lock descriptor is closed for the child: systemd does not inherit it,
# but a test double that spawns the server directly would hold the lock.
systemctl start auth-server.service 9>&- || true

# ── 4. health check ──────────────────────────────────────────────────
step "4/4  Health check"
if wait_healthy; then
  # The update is complete the moment the new build answers: nothing after
  # this line may undo the bundle, so flag success before any output.
  update_succeeded=1
  ok "auth-server healthy"
else
  rollback_and_die "new build (${RELEASE_TAG}) didn't come up healthy"
fi
host_upkeep "$OPERATOR"

say
printf '%s═══════════════════════════════════════════════%s\n' "$c_green" "$c_reset"
printf '%s ✓ Updated to %s (was %s)%s\n' "$c_bold" "$RELEASE_TAG" "${deployed_tag:-unknown}" "$c_reset"
printf '%s═══════════════════════════════════════════════%s\n' "$c_green" "$c_reset"
say
say "  Logs:  ${c_dim}auth logs${c_reset}"
if [[ -n "$deployed_tag" && "$deployed_tag" != "$RELEASE_TAG" ]]; then
  if auth_release_older "$RELEASE_TAG" "$deployed_tag"; then
    say "  Back:  sudo auth update --tag $deployed_tag"
  else
    say "  Roll back: sudo auth update --tag $deployed_tag --allow-downgrade"
  fi
fi
