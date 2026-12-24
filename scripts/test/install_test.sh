#!/usr/bin/env bash
# Root-isolated test for install.sh. The release is a stand-in served from a
# file:// mirror and dnf, git and go are stubs, so the test never installs
# packages, accesses the network or changes anything outside its mktemp
# directory.

set -euo pipefail

[[ $EUID == 0 ]] || { echo 'run as root' >&2; exit 1; }

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
T="$(mktemp -d)"
trap 'rm -rf -- "$T"' EXIT
mkdir -p "$T/bin"
fail() { echo "$*" >&2; exit 1; }

# install.sh runs before the box has any file, so it carries the verifier
# itself: byte for byte the library and pins every later update uses.
sed -n '/^# ── BEGIN scripts\/lib\/release.sh /,/^# ── END scripts\/lib\/release.sh /p' "$REPO/install.sh" | sed '1d;$d' > "$T/embedded.sh"
cmp "$T/embedded.sh" "$REPO/scripts/lib/release.sh" \
  || fail 'install.sh and scripts/lib/release.sh differ: copy the library between the markers in install.sh'
sed -n "/^cosign_lock() {/,/^}/p" "$REPO/install.sh" | grep -E '^(version|linux/)' > "$T/embedded.lock"
grep -E '^(version|linux/)' "$REPO/scripts/cosign.lock" | cmp - "$T/embedded.lock" \
  || fail 'install.sh and scripts/cosign.lock pin different cosign builds'

cat > "$T/bin/dnf" <<'STUB'
#!/bin/bash
printf '%s\n' "$@" >> "$AUTH_INSTALL_CAPTURE/dnf.args"
STUB
for tool in git go node; do
  # shellcheck disable=SC2016  # expanded when the stub runs
  printf '#!/bin/bash\necho "%s $*" >> "$AUTH_INSTALL_CAPTURE/misuse"\nexit 99\n' "$tool" > "$T/bin/$tool"
done
chmod 0755 "$T"/bin/*

# A stand-in cosign, pinned in a copy of the installer.
cat > "$T/cosign" <<'STUB'
#!/bin/bash
while [[ $# -gt 1 ]]; do [[ "$1" != --bundle ]] || bundle="$2"; shift; done
[[ "$(cat "$bundle")" == "sig:$(sha256sum "$1" | cut -d' ' -f1)" ]]
STUB
pin="$(sha256sum "$T/cosign" | cut -d' ' -f1)"
sed -E "s#^(linux/(amd64|arm64)) [0-9a-f]{64}\$#\\1 $pin#" "$REPO/install.sh" > "$T/install.sh"
[[ "$(grep -c "$pin" "$T/install.sh")" == 2 ]]
case "$(uname -m)" in x86_64) arch=amd64 ;; *) arch=arm64 ;; esac
mkdir -p "$T/cosign-dl"; cp "$T/cosign" "$T/cosign-dl/cosign-linux-$arch"

# publish TAG: a release whose auth-admin writes a bootstrap.sh that records
# how it was started. publish_old TAG: one from before extract-deploy.
publish() {
  local dl="$T/mirror/$1" f
  mkdir -p "$dl"
  echo "server $1" > "$dl/auth-server-linux-$arch"
  printf '%s\n' "$ADMIN" > "$dl/auth-admin-linux-$arch"
  printf '{\n  "tag": "%s",\n  "binaries": {\n    "auth-server-linux-%s": {\n      "sha256": "%s"\n    },\n    "auth-admin-linux-%s": {\n      "sha256": "%s"\n    }\n  }\n}\n' "$1" \
    "$arch" "$(sha256sum "$dl/auth-server-linux-$arch" | cut -d' ' -f1)" "$arch" "$(sha256sum "$dl/auth-admin-linux-$arch" | cut -d' ' -f1)" > "$dl/release.json"
  (cd "$dl" && sha256sum "auth-server-linux-$arch" "auth-admin-linux-$arch" release.json > SHA256SUMS)
  for f in "auth-server-linux-$arch" "auth-admin-linux-$arch" SHA256SUMS; do
    printf 'sig:%s\n' "$(sha256sum "$dl/$f" | cut -d' ' -f1)" > "$dl/$f.sigstore.json"
  done
}
# shellcheck disable=SC2016  # expanded when the stand-in runs
ADMIN='#!/bin/bash
[[ "$1" == extract-deploy ]] || exit 2
mkdir "$2"
cat > "$2/bootstrap.sh" <<"BOOT"
printf "%s\n" "$*" "prefer-cache=${AUTH_RELEASE_PREFER_CACHE:-}" "token=${GITHUB_TOKEN:-none}" "brand=${AUTH_BOOTSTRAP_BRAND_NAME:-}" > "$AUTH_INSTALL_CAPTURE/bootstrap.args"
echo "$0" > "$AUTH_INSTALL_CAPTURE/bootstrap.path"
exit "${AUTH_INSTALL_BOOT_RC:-0}"
BOOT'
publish v2026.04.18.1
publish v2026.04.19.1
# shellcheck disable=SC2016
ADMIN='#!/bin/bash
echo "unknown command: $1" >&2
exit 2'
publish v2026.04.17.1
printf '{\n  "tag_name": "v2026.04.19.1"\n}\n' > "$T/latest.json"

run_installer() {  # [VAR=value...] [-- installer arguments]
  local vars=()
  while [[ $# -gt 0 && "$1" != -- ]]; do vars+=("$1"); shift; done
  [[ $# -eq 0 ]] || shift
  rm -f "$T/bootstrap.args" "$T/bootstrap.path"
  env -i \
    PATH="$T/bin:/usr/bin:/bin" \
    HOME="$T" \
    AUTH_INSTALL_CAPTURE="$T" \
    APP_DIR="$T/app" \
    CLI_PATH="$T/prefix/bin/auth" \
    AUTH_RELEASE_CACHE_DIR="$T/cache" \
    AUTH_RELEASE_BASE_URL="file://$T/mirror" \
    AUTH_RELEASE_LATEST_URL="file://$T/latest.json" \
    AUTH_COSIGN_URL="file://$T/cosign-dl" \
    "${vars[@]}" \
    /bin/bash -s -- "$@" < "$T/install.sh"
}
# refused MESSAGE ...: the installer fails with MESSAGE, never starts
# bootstrap and leaves no work directory behind.
refused() {
  local want="$1" out; shift
  if out="$(run_installer "$@" 2>&1)"; then fail "installer reported success, wanted: $want"; fi
  [[ "$out" == *"$want"* ]] || fail "wanted: $want; got: $out"
  [[ ! -e "$T/bootstrap.args" ]] || fail "bootstrap ran after: $want"
  leftovers
}
leftovers() { [[ -z "$(find "$T/cache" -maxdepth 1 -name '.*.*' 2>/dev/null)" ]] || fail "work directory left in $T/cache"; }

/bin/bash "$REPO/install.sh" --help | grep -q 'raw.githubusercontent.com/ElcanoTek/auth/main/install.sh'
refused 'unknown argument' -- --unknown
refused 'never builds on the box' -- --from-source
refused 'must be a release tag' -- --tag main

# The newest release, piped in as the one-liner does.
run_installer GITHUB_TOKEN=tok AUTH_BOOTSTRAP_BRAND_NAME=Example >"$T/install.log" 2>&1 || { cat "$T/install.log" >&2; exit 1; }
[[ "$(cat "$T/bootstrap.args")" == $'--tag v2026.04.19.1\nprefer-cache=1\ntoken=none\nbrand=Example' ]] || fail "bootstrap started with: $(cat "$T/bootstrap.args")"
[[ "$(cat "$T/bootstrap.path")" == "$T/cache/"*/operator/bootstrap.sh && ! -e "$(cat "$T/bootstrap.path")" ]] || fail 'the work directory was not removed'
[[ -f "$T/cache/releases/v2026.04.19.1/release.json" ]] || fail 'the verified release was not kept for bootstrap'
[[ ! -e "$T/misuse" ]] || fail "the installer used: $(cat "$T/misuse")"
leftovers

run_installer -- --tag v2026.04.18.1 >/dev/null 2>&1
[[ "$(head -n1 "$T/bootstrap.args")" == '--tag v2026.04.18.1' ]]
if run_installer AUTH_INSTALL_BOOT_RC=7 >/dev/null 2>&1; then fail 'a failed bootstrap was reported as success'; fi
leftovers

refused 'predates binary-only installs' -- --tag v2026.04.17.1
refused 'could not be verified; nothing was installed' -- --tag v2026.04.10.1
echo tampered >> "$T/mirror/v2026.04.19.1/auth-admin-linux-$arch"
rm -rf "$T/cache/releases"
refused 'could not be verified; nothing was installed'

# A download cut short anywhere runs nothing.
lines="$(wc -l < "$T/install.sh")"
for n in 20 200 $((lines / 2)) $((lines - 1)); do
  rm -f "$T/bootstrap.args"; : > "$T/dnf.args"
  head -n "$n" "$T/install.sh" | env -i PATH="$T/bin:/usr/bin:/bin" AUTH_INSTALL_CAPTURE="$T" APP_DIR="$T/app" AUTH_RELEASE_CACHE_DIR="$T/cache-cut" /bin/bash >/dev/null 2>&1 || true
  [[ ! -e "$T/bootstrap.args" && ! -s "$T/dnf.args" && ! -e "$T/cache-cut" ]] || fail "a download cut at line $n ran something"
done

# An installed box is sent to its own commands.
mkdir -p "$T/app/bin" "$T/prefix/bin"
touch "$T/app/bin/auth-server" "$T/prefix/bin/auth"
refused 'sudo auth update'

# bootstrap.sh without a terminal: a non-interactive run (agents, Ansible, CI)
# must get past the terminal check, and an interactive one must still refuse.
# The real script runs as an unprivileged user, so it stops at its root check
# before it could change anything.
boot="$T/boot"
mkdir -p "$boot"
cp "$REPO/scripts/bootstrap.sh" "$boot/bootstrap.sh"
chmod 0755 "$T" "$boot"
chmod 0644 "$boot/bootstrap.sh"
run_bootstrap_unprivileged() {
  runuser -u nobody -- env -i PATH=/usr/bin:/bin TERM=dumb "$@" \
    /bin/bash "$boot/bootstrap.sh" </dev/null
}

if run_bootstrap_unprivileged AUTH_BOOTSTRAP_NON_INTERACTIVE=1 >"$T/noninteractive.log" 2>&1; then
  echo 'unprivileged bootstrap reported success' >&2
  exit 1
fi
if grep -q 'needs an interactive terminal' "$T/noninteractive.log"; then
  echo 'non-interactive bootstrap demanded a terminal' >&2
  exit 1
fi
grep -q 'run as root' "$T/noninteractive.log"

if run_bootstrap_unprivileged >"$T/interactive.log" 2>&1; then
  echo 'interactive bootstrap ran without a terminal' >&2
  exit 1
fi
grep -q 'needs an interactive terminal' "$T/interactive.log"

echo 'installer tests passed'
