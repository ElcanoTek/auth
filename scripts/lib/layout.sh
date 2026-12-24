#!/usr/bin/env bash
# scripts/lib/layout.sh — the ownership model of an installed auth tree.
#
# Sourced (as root) by bootstrap.sh, update.sh and `auth env check`. The rule
# is that the service user owns only what it must write, and root owns
# everything root executes or sources:
#
#   $APP_DIR                       root:root 0755   nothing but what is below
#   $APP_DIR/bin/*                 root:root 0755   auth-server, auth-admin
#   $APP_DIR/release.json          root:root 0644   the signed manifest of the
#                                                    release bin/ came from
#   $APP_DIR/.env.local            root:auth 0640   secrets; read by the service
#   $DATA_DIR (default $APP_DIR/data)  auth:auth 0700   SQLite + backups
#   $CLI_BIN (/usr/local/bin/auth) root:root 0755   operator command
#   $LIB_DIR (/usr/local/lib/auth) root:root go-w   operator scripts, lib/,
#                                                    cosign.lock, deploy/
#   client bundle checkout         root:root, go-w  pulled by root, read by auth
#
# There is no source tree and no build on the box: root installs verified
# signed release binaries, and the operator files those binaries carry, so a
# compromise of the service account cannot plant code that root runs at the
# next `auth ...`, `auth update` or bundle pull.
#
# Expects APP_DIR and APP_USER to be set; the rest defaults from them. Every
# function is idempotent and safe on an install made under a previous layout
# (service-owned, or with the source synced into $APP_DIR).

: "${APP_DIR:?layout.sh needs APP_DIR}"
: "${APP_USER:?layout.sh needs APP_USER}"
DATA_DIR="${DATA_DIR:-$APP_DIR/data}"
ENV_FILE="${ENV_FILE:-$APP_DIR/.env.local}"
CLI_BIN="${CLI_BIN:-/usr/local/bin/auth}"
# The wrapper finds its scripts next to itself: <prefix>/bin/auth and
# <prefix>/lib/auth.
LIB_DIR="$(dirname -- "$(dirname -- "$CLI_BIN")")/lib/auth"
# Go caches of the on-box builds older versions did; layout_purge_legacy
# removes them.
BUILD_CACHE="${BUILD_CACHE:-/var/cache/auth-build}"

# Upper bound for one staged binary (a Go build here is well under 100 MB).
LAYOUT_MAX_BINARY_BYTES="${LAYOUT_MAX_BINARY_BYTES:-268435456}"

# layout_die reports a refusal and fails the calling function (return 1, not
# exit: inside update.sh's guarded swap block an exit would skip the
# rollback). Every caller propagates it with `|| return 1`; at top level,
# set -e turns it into the script's own die.
layout_die() { printf 'layout: %s\n' "$*" >&2; return 1; }

# layout_require_real PATH refuses a symlink where a real file or directory
# is expected: a service-controlled symlink could redirect a root chown,
# chmod, write or source onto something else.
layout_require_real() {
  local p
  for p in "$@"; do
    if [[ -L "$p" ]]; then
      layout_die "$p is a symlink; a real path is required" || return 1
    fi
  done
  return 0
}

# layout_require_trusted_path PATH refuses a path, or any ancestor of it,
# that the service user owns or that group or others can write: a
# service-controlled ancestor could swap the whole subtree.
layout_require_trusted_path() {
  local p owner mode
  p="$(readlink -f -- "$1")" || { layout_die "$1 does not resolve"; return 1; }
  while :; do
    owner="$(stat -c '%U' "$p")" || { layout_die "cannot stat $p"; return 1; }
    mode="$(stat -c '%a' "$p")"
    [[ "$owner" == "root" ]] || { layout_die "$p is owned by $owner; root must own it and everything above it"; return 1; }
    [[ "$((8#$mode & 8#022))" -eq 0 ]] || { layout_die "$p is writable by group or others"; return 1; }
    [[ "$p" == "/" ]] && break
    p="$(dirname "$p")"
  done
  return 0
}

# layout_require_trusted DIR is layout_require_trusted_path plus a scan of
# everything inside: nothing under a directory root sources scripts from or
# runs git in may be owned by the service user or writable by group or others
# (that covers .git/hooks and the scripts).
layout_require_trusted() {
  local dir="$1" stray
  layout_require_trusted_path "$dir" || return 1
  # A symlink is refused outright: its own owner and mode say nothing about
  # the file root would actually source or the git metadata it would use.
  stray="$(find "$(readlink -f -- "$dir")" \( ! -user root -o -perm -g+w -o -perm -o+w -o -type l \) -print -quit 2>/dev/null)"
  if [[ -n "$stray" ]]; then
    layout_die "$stray is not root's, is writable by group/others, or is a symlink; $dir must be root's alone with no symlinks (chown -R root:root, chmod -R go-w, remove links)" || return 1
  fi
  return 0
}

# layout_require_data_dir refuses a data directory the layout cannot protect:
# inside APP_DIR it must be exactly APP_DIR/data (the ownership pass prunes
# that path; any other nested one would be locked by the pass). A directory
# outside APP_DIR is fine for the layout, but the unit's ReadWritePaths must
# name it.
# An external path comes from .env.local, which the service user could
# write under the previous layout, so it is never created or claimed here:
# it must already exist as a real directory the service user owns, below
# root-owned parents. Anything else (a system directory, a path the operator
# has not prepared) is refused, and the operator prepares it by hand.
layout_require_data_dir() {
  local app data
  app="$(readlink -m -- "$APP_DIR")"; data="$(readlink -m -- "$DATA_DIR")"
  case "$data" in
    "$app/data") return 0 ;;
    "$app"|"$app"/*) layout_die "AUTH_DATA_DIR=$DATA_DIR is inside $APP_DIR but is not $APP_DIR/data; only that path is supported inside the install" || return 1 ;;
  esac
  [[ -d "$data" && ! -L "$DATA_DIR" ]] || { layout_die "AUTH_DATA_DIR=$DATA_DIR is outside $APP_DIR and does not exist as a real directory; create it as root (install -d -m 0700 -o $APP_USER -g $APP_USER $DATA_DIR) first"; return 1; }
  [[ "$(stat -c '%U' "$data")" == "$APP_USER" ]] || { layout_die "AUTH_DATA_DIR=$DATA_DIR is outside $APP_DIR and is not owned by $APP_USER; the layout never claims a directory it did not create"; return 1; }
  layout_require_trusted_path "$(dirname "$data")" || return 1
  return 0
}

# layout_read_env FILE exports the KEY=VALUE settings of an env file without
# executing it: the file may have been writable by the service user under
# the previous layout, so it is data, never shell. Quoting rules match the
# server's loader (one matched quote pair, a trailing comment on bare values).
layout_read_env() {
  local file="$1" line key v
  [[ -f "$file" ]] || return 0
  layout_require_real "$file" || return 1
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line#"${line%%[![:space:]]*}"}"
    [[ "$line" =~ ^([A-Za-z_][A-Za-z0-9_]*)[[:space:]]*=(.*)$ ]] || continue
    key="${BASH_REMATCH[1]}"; v="${BASH_REMATCH[2]}"
    # Only the service's own settings: a legacy file could carry
    # LD_PRELOAD, PATH or BASH_ENV, which must never reach a root process.
    case "$key" in
      AUTH_*|SENDGRID_API_KEY) ;;
      *) continue ;;
    esac
    export "$key=$(env_unquote "$v")"
  done < "$file"
}

# env_unquote RAW prints the value of one env-file assignment the way the
# server's loader reads it: surrounding whitespace trimmed; a double-quoted
# value ends at the first unescaped quote and unescapes \" and \; a
# single-quoted value ends at the next quote; a bare value ends at the first
# " #". Shared shape with internal/config's envFileValue.
env_unquote() {
  local v="$1" out="" i c n
  v="${v#"${v%%[![:space:]]*}"}"
  v="${v%"${v##*[![:space:]]}"}"
  case "$v" in
    \"*)
      i=1
      while (( i < ${#v} )); do
        c="${v:i:1}"
        if [[ "$c" == "\\" ]]; then
          n="${v:i+1:1}"
          if [[ "$n" == '"' || "$n" == "\\" ]]; then out+="$n"; (( i += 2 )); continue; fi
          out+="$c"; (( i++ )); continue
        fi
        [[ "$c" == '"' ]] && break
        out+="$c"; (( i++ ))
      done
      printf '%s' "$out" ;;
    \'*) v="${v:1}"; printf '%s' "${v%%\'*}" ;;
    *) v="${v%%#*}"; printf '%s' "${v%"${v##*[![:space:]]}"}" ;;
  esac
}


# layout_install_file SRC DEST [MODE] copies SRC onto DEST as a root-owned
# regular file, by rename. A symlink destination is replaced; a symlink source
# is refused. GNU install would follow either.
layout_install_file() {
  local src="$1" dest="$2" mode="${3:-0755}" dir tmp
  if [[ -L "$src" || ! -f "$src" ]]; then
    layout_die "refusing to install $dest: $src is missing or a symlink" || return 1
  fi
  dir="$(dirname -- "$dest")"
  if [[ -L "$dir" ]]; then
    layout_die "refusing to install under symlink $dir" || return 1
  fi
  if [[ ! -d "$dir" ]]; then
    mkdir -p -- "$dir" || return 1
    if [[ $EUID -eq 0 ]]; then
      chown root:root -- "$dir" && chmod 0755 -- "$dir" || return 1
    fi
  fi
  tmp="$(mktemp "$dir/.install.XXXXXX")" || return 1
  if ! cp -f -- "$src" "$tmp" || { [[ $EUID -eq 0 ]] && ! chown root:root -- "$tmp"; } \
    || ! chmod "$mode" -- "$tmp" || ! mv -Tf -- "$tmp" "$dest"; then
    rm -f -- "$tmp"
    return 1
  fi
}

# layout_stage_release STAGING TAG downloads and verifies TAG's signed release
# into STAGING (lib/release.sh must be sourced), then has the verified
# auth-admin write the operator files it carries into STAGING/operator.
# STAGING ends up root-owned and unwritable by others, but traversable, so the
# service user can run STAGING/bin/auth-server for the pre-flight check.
# Returns 3, with the binaries staged, for a release from before the binaries
# carried operator files. Nothing is run before its signature is verified.
layout_stage_release() {
  local staging="$1" tag="$2" cache="${AUTH_RELEASE_CACHE_DIR:-/var/cache/auth-release}" out rc=0 f
  layout_require_real "$staging" || return 1
  chown root:root "$staging" && chmod 0700 "$staging" || return 1
  auth_release_fetch "$tag" "$staging" "$cache" || return 1
  # As root, unlike everything else auth-admin does: files the service user
  # wrote could be changed by it before root installs and runs them.
  out="$(env -i PATH="$PATH" "$staging/bin/auth-admin" extract-deploy "$staging/operator" 2>&1)" || rc=$?
  chown -R -h root:root "$staging" || return 1
  chmod 0755 "$staging" "$staging/bin" && chmod -R go-w "$staging" || return 1
  if [[ "$rc" -ne 0 ]]; then
    if [[ "$rc" -eq 2 && "$out" == "unknown command: extract-deploy"* ]]; then return 3; fi
    layout_die "auth-admin of $tag could not write its operator files: ${out:0:300}" || return 1
  fi
  for f in update.sh doctor.sh bootstrap.sh cosign.lock lib/release.sh lib/layout.sh lib/envfile.sh \
    deploy/auth-cli deploy/auth-server.service deploy/auth.target deploy/Caddyfile deploy/motd; do
    [[ -f "$staging/operator/$f" && ! -L "$staging/operator/$f" && -s "$staging/operator/$f" ]] \
      || { layout_die "auth-admin of $tag carries no $f; refusing the release"; return 1; }
  done
}

# layout_install_binaries STAGING installs the two verified binaries of
# STAGING as root:root 0755 and the signed release.json that names them. The
# staging copy must still be root's alone.
layout_install_binaries() {
  local staging="$1" bin p size
  layout_require_real "$APP_DIR" "$APP_DIR/bin" "$staging" "$staging/bin" || return 1
  install -d -m 0755 -o root -g root "$APP_DIR" "$APP_DIR/bin" || return 1
  if [[ -n "$(find "$staging" \( ! -user root -o \( ! -type l -perm /022 \) \) -print -quit)" ]]; then
    layout_die "$staging is not root's alone; refusing to install from it" || return 1
  fi
  # Both are checked before either is installed.
  for bin in auth-server auth-admin; do
    p="$staging/bin/$bin"
    if [[ -L "$p" || ! -f "$p" ]]; then
      layout_die "$p is not a regular file; refusing to install it" || return 1
    fi
    size="$(stat -c %s "$p")" || return 1
    if [[ "$size" -eq 0 || "$size" -ge "$LAYOUT_MAX_BINARY_BYTES" ]]; then
      layout_die "$p is $size bytes (empty or over the ${LAYOUT_MAX_BINARY_BYTES}-byte cap); refusing to install it" || return 1
    fi
    if ! head -c 4 -- "$p" | cmp -s - <(printf '\x7fELF'); then
      layout_die "$p is not an ELF executable; refusing to install it" || return 1
    fi
  done
  for bin in auth-server auth-admin; do
    install -o root -g root -m 0755 "$staging/bin/$bin" "$APP_DIR/bin/$bin" || return 1
  done
  layout_install_file "$staging/release.json" "$APP_DIR/release.json" 0644 || return 1
}

# layout_install_operator FROM makes LIB_DIR a root-owned copy of FROM (what
# `auth-admin extract-deploy` wrote, or a backup of LIB_DIR) and installs its
# wrapper as CLI_BIN. LIB_DIR is replaced as a whole, by rename, so no file of
# another release stays behind and a script running from it keeps the file it
# has open.
layout_install_operator() {
  local from="$1" parent new old
  layout_require_real "$from" "$LIB_DIR" "$(dirname -- "$LIB_DIR")" || return 1
  if [[ -n "$(find "$from" \( ! -type f ! -type d \) -print -quit)" ]]; then
    layout_die "$from holds something that is not a file or directory; refusing to install it" || return 1
  fi
  parent="$(dirname -- "$LIB_DIR")"
  [[ -d "$parent" ]] || install -d -m 0755 -o root -g root "$parent" || return 1
  new="$(mktemp -d "$parent/.auth.new.XXXXXX")" || return 1
  # -R without --preserve=context: the copies take the SELinux label of where
  # they land.
  if ! cp -R -- "$from/." "$new/" || ! chown -R root:root "$new" \
    || ! find "$new" -type d -exec chmod 0755 {} + || ! find "$new" -type f -exec chmod 0644 {} + \
    || ! find "$new" \( -path "$new/*.sh" ! -path "$new/lib/*" -o -path "$new/deploy/auth-cli" \) -exec chmod 0755 {} +; then
    rm -rf "$new"
    return 1
  fi
  old=""
  if [[ -e "$LIB_DIR" ]]; then
    if ! old="$(mktemp -d "$parent/.auth.old.XXXXXX")" || ! mv -T -- "$LIB_DIR" "$old/auth"; then
      rm -rf "$new" "$old"
      return 1
    fi
  fi
  if ! mv -T -- "$new" "$LIB_DIR"; then
    [[ -z "$old" ]] || mv -T -- "$old/auth" "$LIB_DIR" || true
    rm -rf "$new" "$old"
    return 1
  fi
  [[ -z "$old" ]] || rm -rf "$old"
  # The wrapper last: it is what needs the rest.
  if [[ -f "$from/deploy/auth-cli" ]]; then
    layout_install_file "$from/deploy/auth-cli" "$CLI_BIN" || return 1
  fi
}

# layout_operator_current FROM: LIB_DIR and the wrapper are already FROM's.
layout_operator_current() {
  diff -rq "$1" "$LIB_DIR" >/dev/null 2>&1 && cmp -s "$1/deploy/auth-cli" "$CLI_BIN" \
    && [[ -x "$CLI_BIN" && ! -L "$CLI_BIN" && ! -L "$LIB_DIR" ]] \
    && [[ -z "$(find "$LIB_DIR" "$CLI_BIN" \( ! -user root -o -perm /022 -o -type l \) -print -quit)" ]]
}

# layout_deployed_tag prints the release tag the installed binaries came from,
# or nothing when it cannot tell. release.json says so; an install from before
# that file is recognised by its auth-server, among the verified releases the
# box keeps.
layout_deployed_tag() {
  local cache="${AUTH_RELEASE_CACHE_DIR:-/var/cache/auth-release}" tag="" arch sha d
  if [[ -f "$APP_DIR/release.json" && ! -L "$APP_DIR/release.json" ]]; then
    tag="$(auth_release_json_field "$APP_DIR/release.json" tag)"
  elif [[ -f "$APP_DIR/bin/auth-server" ]] && arch="$(auth_release_arch 2>/dev/null)"; then
    sha="$(sha256sum "$APP_DIR/bin/auth-server" | awk '{print $1}')"
    for d in "$cache/releases"/v*; do
      [[ -f "$d/SHA256SUMS" ]] || continue
      if [[ "$(auth_release_sum "$d/SHA256SUMS" "auth-server-linux-$arch")" == "$sha" ]] \
        && { [[ -z "$tag" ]] || auth_release_older "$tag" "${d##*/}"; }; then
        tag="${d##*/}"
      fi
    done
  fi
  if auth_release_is_tag "$tag"; then printf '%s' "$tag"; fi
}

# layout_binaries_intact: both installed binaries and the release manifest are
# real, root-owned, non-group/world-writable paths (not a legacy service-owned
# tree) and both binaries match the digests recorded in release.json.
layout_binaries_intact() {
  local arch bin want
  layout_require_real "$APP_DIR" "$APP_DIR/bin" "$APP_DIR/release.json" "$APP_DIR/bin/auth-server" "$APP_DIR/bin/auth-admin" >/dev/null 2>&1 || return 1
  layout_require_trusted_path "$APP_DIR/release.json" >/dev/null 2>&1 || return 1
  layout_require_trusted_path "$APP_DIR/bin/auth-server" >/dev/null 2>&1 || return 1
  layout_require_trusted_path "$APP_DIR/bin/auth-admin" >/dev/null 2>&1 || return 1
  arch="$(auth_release_arch)" || return 1
  for bin in auth-server auth-admin; do
    want="$(auth_release_json_sha "$APP_DIR/release.json" "$bin-linux-$arch")"
    [[ -n "$want" && "$(sha256sum "$APP_DIR/bin/$bin" 2>/dev/null | awk '{print $1}')" == "$want" ]] || return 1
  done
}

# layout_purge_legacy removes what older versions kept on the box and nothing
# reads any more: the source tree synced into APP_DIR, by name, and the Go
# caches. Anything else under APP_DIR is left alone. Run it only once the new
# release is healthy: a rolled-back older wrapper needs $APP_DIR/scripts.
layout_purge_legacy() {
  local name removed=()
  layout_require_real "$APP_DIR" || return 1
  for name in cmd internal docs deploy scripts .github .claude .cache go \
    go.mod go.sum Makefile install.sh stack.conf flag.lock boxfiles.go boxfiles_test.go AGENTS.md CLAUDE.md README.md CONTRIBUTING.md \
    SECURITY.md LICENSE NOTICE .gitignore .gitleaksignore .env.local.example; do
    [[ -e "$APP_DIR/$name" || -L "$APP_DIR/$name" ]] || continue
    rm -rf -- "${APP_DIR:?}/$name" || return 1
    removed+=("$name")
  done
  if [[ -e "$BUILD_CACHE" ]]; then rm -rf -- "$BUILD_CACHE" || return 1; fi
  if [[ ${#removed[@]} -gt 0 ]]; then
    printf 'layout: removed the old source copy from %s (%s)\n' "$APP_DIR" "${removed[*]}" >&2
  fi
}

# layout_apply enforces the ownership model on whatever is at APP_DIR now,
# including a tree installed under the previous layout: one pass makes
# everything root-owned and unwritable by others, pruning the data
# directory (never touched, not even briefly) and the env file, which get
# their own owners.
layout_apply() {
  layout_require_real "$APP_DIR" "$DATA_DIR" "$ENV_FILE" || return 1
  install -d -m 0755 -o root -g root "$APP_DIR" || return 1
  find "$APP_DIR" \( -path "$DATA_DIR" -o -path "$ENV_FILE" \) -prune -o -print0 \
    | xargs -0 -r chown -h root:root || return 1
  find "$APP_DIR" \( -path "$DATA_DIR" -o -path "$ENV_FILE" \) -prune -o ! -type l -print0 \
    | xargs -0 -r chmod go-w || return 1
  if [[ -f "$ENV_FILE" ]]; then
    chown root:"$APP_USER" "$ENV_FILE" || return 1
    chmod 0640 "$ENV_FILE" || return 1
  fi
  layout_require_data_dir || return 1
  install -d -m 0700 -o "$APP_USER" -g "$APP_USER" "$DATA_DIR" || return 1
  # Reclaim the service's own files (a root-run CLI left root-owned WAL
  # files under the previous layout) without following symlinks and without
  # touching hard links: a file with more than one name may be a system file
  # linked in from elsewhere, and its ownership is not this directory's.
  find "$DATA_DIR" -xdev \( -type d -o \( -type f -links 1 \) \) ! -user "$APP_USER" -exec chown -h "$APP_USER:$APP_USER" {} + || return 1
  chmod 0700 "$DATA_DIR" || return 1
}

# layout_bundle_git DIR ARGS runs git in a bundle checkout with hooks off and
# auto-maintenance kept in the foreground: hooks are never versioned, so a
# remote cannot need them (and a previously service-writable checkout could
# carry one), and detached git maintenance/gc would leave transient .git lock
# files racing layout_bundle's recursive chown and chmod right after a pull.
layout_bundle_git() {
  local dir="$1"; shift
  git -c safe.directory="$dir" -c core.hooksPath=/dev/null -c core.fsmonitor=false -c maintenance.autoDetach=false -c gc.autoDetach=false -C "$dir" "$@"
}

# layout_bundle_restore DIR COMMIT puts a bundle checkout back on COMMIT
# when a run that advanced it did not complete, so the running service is
# not left with a bundle it never accepted. A checkout already on COMMIT is
# left alone; an empty COMMIT (nothing was recorded) is a no-op.
layout_bundle_restore() {
  local dir="$1" commit="$2"
  [[ -n "$commit" && -d "$dir/.git" ]] || return 0
  [[ "$(layout_bundle_git "$dir" rev-parse HEAD 2>/dev/null)" != "$commit" ]] || return 0
  layout_bundle_git "$dir" reset --hard --quiet "$commit" 2>/dev/null \
    || { layout_die "could not put the bundle in $dir back on ${commit:0:12}; check it before restarting the service" || return 1; }
  printf 'layout: client bundle in %s put back on %s (the run did not complete)\n' "$dir" "${commit:0:12}" >&2
}

# layout_bundle_migrate DIR re-clones a bundle checkout that is not root's
# alone (the previous layout gave it to the service user). Ownership alone
# would not make it safe to run git in as root: .git/config can name
# commands (credential helpers, fsmonitor, ssh command) and hooks may be
# planted, so the remote URL, the old commit and the old branch are read as
# data, a fresh root-owned clone is put back on that branch and commit, and
# it replaces the directory; the old one is kept beside it for inspection.
# A checkout that is already root's alone is only re-tightened.
layout_bundle_migrate() {
  local dir="$1" url fresh
  [[ -d "$dir/.git" ]] || return 0
  layout_require_real "$dir" "$dir/.git" || return 1
  # The checkout's parents must be root's: a service-writable parent could
  # replace a root-owned checkout wholesale.
  layout_require_trusted_path "$(dirname "$(readlink -f -- "$dir")")" || return 1
  # Only a checkout that is already root's alone is kept: every path
  # root-owned, nothing group/world-writable, and no symlink anywhere under
  # .git (git metadata root runs with). Tracked symlinks in the working tree
  # are allowed: bundles ship them (a CLAUDE.md -> AGENTS.md alias) and the
  # server resolves branding paths inside the bundle itself. Anything else
  # is re-cloned.
  if [[ -z "$(find "$dir" \( ! -user root -o \( ! -type l -a \( -perm -g+w -o -perm -o+w \) \) \) -print -quit)" \
        && -z "$(find "$dir/.git" -type l -print -quit)" ]]; then
    layout_bundle "$dir" || return 1
    return 0
  fi
  # The remote is read from the old config as data and must be an ordinary
  # https or ssh remote; anything else (a local path, an exotic transport)
  # is refused rather than cloned.
  url="$(git config --file "$dir/.git/config" --get remote.origin.url)" || { layout_die "cannot read remote.origin.url of $dir"; return 1; }
  case "$url" in
    https://*|ssh://*|git@*:*) ;;
    file:///*|/*)
      # A local repository is acceptable only when root alone can write it.
      layout_require_trusted "${url#file://}" || return 1 ;;
    *) layout_die "the client bundle remote $url is not an https, ssh or root-owned local repository; re-clone it by hand into a root-owned directory"; return 1 ;;
  esac
  # The old checkout's commit and branch are read as data (HEAD and its ref
  # file, never a git command in the untrusted repository) and the fresh
  # clone is put back on them, so the running service keeps exactly the
  # bundle it had and the update that follows treats the remote's tip as an
  # ordinary pull with the usual rollback baseline.
  # Fail closed: if the running service's commit or branch cannot be
  # identified, the checkout is detached, the branch is gone from the
  # remote, or the commit is, nothing is replaced and the operator re-clones
  # by hand. A silent jump to another branch or the tip would change what
  # the service serves, and a detached checkout that could not pull before
  # must not start pulling after.
  local old_head old_branch
  old_head="$(layout_git_head_as_data "$dir")"
  old_branch="$(layout_git_branch_as_data "$dir")"
  [[ -n "$old_head" ]] || { layout_die "cannot read the commit the client bundle at $dir is on; re-clone it by hand into a root-owned directory at the commit the service should serve"; return 1; }
  [[ -n "$old_branch" ]] || { layout_die "the client bundle at $dir is a detached checkout (commit ${old_head:0:12}); re-clone it by hand into a root-owned directory at that commit"; return 1; }
  fresh="$(mktemp -d "${dir}.fresh.XXXXXX")" || return 1
  git -c core.hooksPath=/dev/null -c maintenance.autoDetach=false -c gc.autoDetach=false clone --quiet "$url" "$fresh/checkout" || { rm -rf "$fresh"; layout_die "could not re-clone the client bundle from its remote (does the box's git credential cover it?)"; return 1; }
  # The same branch as before, tracking the remote, so the pulls that follow
  # fast-forward the branch the operator chose. The remote ref is named in
  # full: the shorthand "origin/NAME" would also match a tag of that name.
  if ! git -C "$fresh/checkout" -c core.hooksPath=/dev/null rev-parse --verify --quiet "refs/remotes/origin/$old_branch" >/dev/null; then
    rm -rf "$fresh"
    layout_die "the client bundle at $dir is on branch $old_branch, which its remote no longer has; re-clone it by hand into a root-owned directory (the service keeps running on the current checkout)" || return 1
  fi
  git -C "$fresh/checkout" -c core.hooksPath=/dev/null checkout --quiet -B "$old_branch" "refs/remotes/origin/$old_branch" || { rm -rf "$fresh"; return 1; }
  git -C "$fresh/checkout" -c core.hooksPath=/dev/null branch --quiet --set-upstream-to="refs/remotes/origin/$old_branch" "$old_branch" || { rm -rf "$fresh"; return 1; }
  [[ "$(git -C "$fresh/checkout" -c core.hooksPath=/dev/null rev-parse --symbolic-full-name '@{upstream}' 2>/dev/null)" == "refs/remotes/origin/$old_branch" ]] \
    || { rm -rf "$fresh"; layout_die "could not make the re-cloned bundle track origin/$old_branch"; return 1; }
  # The old commit must exist on the remote's history; otherwise fail closed.
  if ! git -C "$fresh/checkout" -c core.hooksPath=/dev/null cat-file -e "$old_head^{commit}" 2>/dev/null; then
    rm -rf "$fresh"
    layout_die "the client bundle at $dir is on commit ${old_head:0:12}, which its remote no longer has; re-clone it by hand into a root-owned directory (the service keeps running on the current checkout)" || return 1
  fi
  git -C "$fresh/checkout" -c core.hooksPath=/dev/null reset --hard --quiet "$old_head" || { rm -rf "$fresh"; return 1; }
  mv "$dir" "${dir}.legacy-$(date +%Y%m%d%H%M%S)" || return 1
  mv "$fresh/checkout" "$dir" || return 1
  rmdir "$fresh" || true
  layout_bundle "$dir" || return 1
  printf 'layout: re-cloned the client bundle at %s (previous checkout kept beside it)\n' "$dir" >&2
}

# layout_git_head_as_data DIR prints the commit a checkout is on by reading
# .git/HEAD and the ref it names as plain files (packed-refs included), so
# no git command runs in a repository whose config cannot be trusted.
# Prints nothing when it cannot tell.
layout_git_head_as_data() {
  local dir="$1" head ref line
  head="$(head -c 200 "$dir/.git/HEAD" 2>/dev/null | tr -d '\n')" || return 0
  case "$head" in
    ref:*)
      ref="${head#ref:}"; ref="${ref#"${ref%%[![:space:]]*}"}"
      [[ "$ref" =~ ^refs/[A-Za-z0-9._/-]+$ ]] || return 0
      if [[ -f "$dir/.git/$ref" ]]; then
        line="$(head -c 40 "$dir/.git/$ref")"
      elif [[ -f "$dir/.git/packed-refs" ]]; then
        line="$(awk -v r="$ref" '$2 == r { print $1; exit }' "$dir/.git/packed-refs")"
      fi
      ;;
    *) line="$head" ;;
  esac
  [[ "$line" =~ ^[0-9a-f]{40}$ ]] && printf '%s' "$line"
  return 0
}

# layout_git_branch_as_data DIR prints the branch a checkout has checked
# out, read from .git/HEAD as a file; nothing for a detached HEAD.
layout_git_branch_as_data() {
  local head
  head="$(head -c 200 "$1/.git/HEAD" 2>/dev/null | tr -d '\n')" || return 0
  [[ "$head" =~ ^ref:[[:space:]]*refs/heads/([A-Za-z0-9._/-]+)$ ]] && printf '%s' "${BASH_REMATCH[1]}"
  return 0
}

# layout_bundle DIR makes a client bundle checkout root-owned and readable:
# root pulls it, the service only reads it, and nothing under .git (hooks
# included) is writable by the service. Any hook left in it is removed.
layout_bundle() {
  local dir="$1"
  [[ -d "$dir" ]] || return 0
  layout_require_real "$dir" || return 1
  chown -R -h root:root "$dir" || return 1
  find "$dir" ! -type l -exec chmod go-w,go+rX {} + || return 1
  if [[ -d "$dir/.git/hooks" ]]; then
    find "$dir/.git/hooks" -type f ! -name '*.sample' -delete || return 1
  fi
  return 0
}

# layout_check prints one line per rule that is violated and returns 1 if
# any is; used by `auth env check` and the test harness.
layout_check() {
  local bad=0 got bin
  got="$(stat -c '%U:%G %a' "$APP_DIR" 2>/dev/null || echo missing)"
  [[ "$got" == "root:root 755" ]] || { echo "$APP_DIR is $got, want root:root 755"; bad=1; }
  for bin in auth-server auth-admin; do
    got="$(stat -c '%U:%G %a' "$APP_DIR/bin/$bin" 2>/dev/null || echo missing)"
    [[ "$got" == "root:root 755" ]] || { echo "$APP_DIR/bin/$bin is $got, want root:root 755"; bad=1; }
  done
  got="$(find "$LIB_DIR" "$CLI_BIN" \( ! -user root -o -perm /022 -o -type l \) -print -quit 2>/dev/null || true)"
  if [[ ! -d "$LIB_DIR" || ! -f "$CLI_BIN" ]]; then
    echo "$LIB_DIR or $CLI_BIN is missing"; bad=1
  elif [[ -n "$got" ]]; then
    echo "$got is not root's, is writable by group or others, or is a symlink"; bad=1
  fi
  if [[ -e "$ENV_FILE" ]]; then
    got="$(stat -c '%U:%G %a' "$ENV_FILE")"
    [[ "$got" == "root:$APP_USER 640" && ! -L "$ENV_FILE" ]] || { echo "$ENV_FILE is $got, want a regular file root:$APP_USER 640"; bad=1; }
  fi
  got="$(stat -c '%U:%G %a' "$DATA_DIR" 2>/dev/null || echo missing)"
  [[ "$got" == "$APP_USER:$APP_USER 700" ]] || { echo "$DATA_DIR is $got, want $APP_USER:$APP_USER 700"; bad=1; }
  # Nothing the service user owns or can write outside its data directory.
  local stray
  stray="$(find "$APP_DIR" -path "$DATA_DIR" -prune -o \( -user "$APP_USER" -o -group "$APP_USER" -o -perm -o+w -o -type l \) ! -path "$ENV_FILE" -print 2>/dev/null | head -5)"
  if [[ -n "$stray" ]]; then
    echo "service-owned, writable or symlinked paths outside $DATA_DIR:"
    printf '%s\n' "$stray" | sed 's/^/  /'
    bad=1
  fi
  return $bad
}
