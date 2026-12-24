#!/usr/bin/env bash
# Focused dispatch tests for the auth operator wrapper. The sudo stub records
# the privileged command instead of executing it, so this runs without root
# and never touches /opt/auth.

set -euo pipefail

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT

mkdir -p "$T/bin"
CAPTURE="$T/sudo.args"

# The wrapper as installed: <prefix>/bin/auth with its scripts in
# <prefix>/lib/auth. It runs a script as root only when root alone can write
# it; the stat stub says so for them unless $T/not-root exists.
PREFIX="$T/prefix"
LIB="$PREFIX/lib/auth"
mkdir -p "$PREFIX/bin" "$LIB/lib"
cp "$REPO/deploy/auth-cli" "$PREFIX/bin/auth"
cp "$REPO"/scripts/{update,doctor,bootstrap}.sh "$LIB/"
cp "$REPO"/scripts/lib/*.sh "$LIB/lib/"
cat > "$T/bin/stat" <<STUB
#!/usr/bin/env bash
case "\${*: -1}" in
  "$LIB"/*) if [[ ! -e "$T/not-root" ]]; then
      case "\$*" in *"%U %a"*) echo "root 755"; exit 0 ;; *%U*) echo root; exit 0 ;; *%a*) echo 755; exit 0 ;; esac
    fi ;;
esac
exec /usr/bin/stat "\$@"
STUB
chmod 0755 "$T/bin/stat"

cat > "$T/bin/sudo" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$@" > "$AUTH_CLI_CAPTURE"
STUB
chmod 0755 "$T/bin/sudo"

run_update_dispatch() {
  env -i \
    PATH="$T/bin:/usr/bin:/bin" \
    HOME="$T" \
    TERM=dumb \
    AUTH_CLI_CAPTURE="$CAPTURE" \
    "$@" \
    bash "$PREFIX/bin/auth" update --probe
}

assert_args() {
  local want="$1" got
  got="$(cat "$CAPTURE")"
  if [[ "$got" != "$want" ]]; then
    printf 'auth update dispatch mismatch\nwant:\n%s\ngot:\n%s\n' "$want" "$got" >&2
    exit 1
  fi
}

run_update_dispatch AUTH_UPDATE_YES=1
assert_args $'env\nAUTH_UPDATE_YES=1\nbash\n'"$LIB"$'/update.sh\n--probe'

run_update_dispatch
assert_args $'bash\n'"$LIB"$'/update.sh\n--probe'

run_update_dispatch AUTH_UPDATE_YES=0
assert_args $'bash\n'"$LIB"$'/update.sh\n--probe'

run_update_dispatch AUTH_UPDATE_TAG=v2026.04.19.1 AUTH_UPDATE_ALLOW_DOWNGRADE=1
assert_args $'env\nAUTH_UPDATE_TAG=v2026.04.19.1\nAUTH_UPDATE_ALLOW_DOWNGRADE=1\nbash\n'"$LIB"$'/update.sh\n--probe'

# A token crosses sudo by name; its value is never an argument.
run_update_dispatch GITHUB_TOKEN=tok-one GH_TOKEN=tok-two
assert_args $'--preserve-env=GITHUB_TOKEN\n--preserve-env=GH_TOKEN\nbash\n'"$LIB"$'/update.sh\n--probe'

# Building on the box is gone, and says so without reaching sudo.
refuses_build() {
  local out
  rm -f "$CAPTURE"
  if out="$(env -i PATH="$T/bin:/usr/bin:/bin" HOME="$T" TERM=dumb AUTH_CLI_CAPTURE="$CAPTURE" "$@" 2>&1)"; then
    echo "expected a refusal: $*" >&2; exit 1
  fi
  [[ "$out" == *"signed CI releases only and never builds on the box"* ]] || { printf 'unclear refusal: %s\n' "$out" >&2; exit 1; }
  [[ ! -e "$CAPTURE" ]] || { echo "sudo was reached: $*" >&2; exit 1; }
}
refuses_build bash "$PREFIX/bin/auth" rebuild
refuses_build AUTH_FROM_SOURCE=1 bash "$PREFIX/bin/auth" update
refuses_build AUTH_UPDATE_NO_PULL=1 bash "$PREFIX/bin/auth" update
for script in update.sh bootstrap.sh; do
  refuses_build AUTH_BOOTSTRAP_NON_INTERACTIVE=1 bash "$REPO/scripts/$script" --from-source
  refuses_build AUTH_BOOTSTRAP_NON_INTERACTIVE=1 AUTH_FROM_SOURCE=1 bash "$REPO/scripts/$script"
done
refuses_build bash "$REPO/scripts/update.sh" --no-pull
# Handed over from an old script's --from-source: that script would not go on.
if out="$(AUTH_UPDATE_REEXEC=1 AUTH_FROM_SOURCE=1 bash "$REPO/scripts/update.sh" 2>&1)" || [[ "$out" != *"sudo bash $REPO/scripts/update.sh"* ]]; then
  printf 'no way on after a refused hand-over: %s\n' "$out" >&2
  exit 1
fi
refuses_build bash "$REPO/scripts/update.sh" --branch=main
refuses_build bash "$REPO/install.sh" --from-source

# A script others can write is never run as root, and an installed copy that
# is present but wrong does not fall back to the old checkout.
touch "$T/not-root"
rm -f "$CAPTURE"
if out="$(run_update_dispatch 2>&1)" || [[ "$out" != *"refusing to run $LIB/update.sh as root"* || -e "$CAPTURE" ]]; then
  printf 'a script others can write was run: %s\n' "$out" >&2
  exit 1
fi
rm -f "$T/not-root"

# With no installed copy the wrapper of a box being upgraded for the first
# time uses the old checkout; nothing else names it.
[[ "$(grep -c '/opt/auth-src' "$REPO/deploy/auth-cli")" == 1 ]]
grep -q '^LEGACY_SCRIPTS=/opt/auth-src/scripts$' "$REPO/deploy/auth-cli"
if [[ ! -e /opt/auth-src ]]; then
  mv "$LIB/update.sh" "$T/update.sh.away"
  if out="$(run_update_dispatch 2>&1)" || [[ "$out" != *"$LIB/update.sh is not installed"* ]]; then
    printf 'a missing script is not reported: %s\n' "$out" >&2
    exit 1
  fi
  mv "$T/update.sh.away" "$LIB/update.sh"
fi

if [[ $EUID -ne 0 ]]; then
  if out="$(env -i PATH="$T/bin:/usr/bin:/bin" HOME="$T" bash "$PREFIX/bin/auth" bootstrap 2>&1)" \
    || [[ "$out" != *"sudo auth bootstrap"* ]]; then
    printf 'auth bootstrap without root: %s\n' "$out" >&2
    exit 1
  fi
fi

# layout_bundle_git must disable hooks and fsmonitor and keep auto-maintenance
# in the foreground so transient .git lock files cannot race layout_bundle's
# recursive chown/chmod immediately after a pull.
GIT_CAPTURE="$T/git.args"
cat > "$T/bin/git" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$@" > "$AUTH_GIT_CAPTURE"
STUB
chmod 0755 "$T/bin/git"

(
  export PATH="$T/bin:/usr/bin:/bin"
  export AUTH_GIT_CAPTURE="$GIT_CAPTURE"
  APP_DIR="$T/app"
  APP_USER=auth
  # shellcheck disable=SC1091
  . "$REPO/scripts/lib/layout.sh"
  layout_bundle_git "$T/auth-client" pull --ff-only --quiet
)

got_git="$(cat "$GIT_CAPTURE")"
want_git=$'-c\nsafe.directory='"$T/auth-client"$'\n-c\ncore.hooksPath=/dev/null\n-c\ncore.fsmonitor=false\n-c\nmaintenance.autoDetach=false\n-c\ngc.autoDetach=false\n-C\n'"$T/auth-client"$'\npull\n--ff-only\n--quiet'
if [[ "$got_git" != "$want_git" ]]; then
  printf 'layout_bundle_git args mismatch\nwant:\n%s\ngot:\n%s\n' "$want_git" "$got_git" >&2
  exit 1
fi

echo "auth CLI dispatch tests passed"
