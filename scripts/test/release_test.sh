#!/usr/bin/env bash
# scripts/test/release_test.sh — non-root unit tests for version.sh,
# retry-transient.sh, release-push-rejection.sh, release-newer-published.sh,
# and scripts/lib/release.sh.

set -euo pipefail

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT

# ── 1. scripts/version.sh ──────────────────────────────────────────────
G="$T/ver-repo"
git init -q -b main "$G"
git -C "$G" config user.email t@example.com
git -C "$G" config user.name t
mkdir -p "$G/scripts"
cp "$REPO/scripts/version.sh" "$G/scripts/version.sh"
chmod 0755 "$G/scripts/version.sh"
git -C "$G" add scripts/version.sh
git -C "$G" commit -qm "c1"
c1="$(git -C "$G" rev-parse HEAD)"

[[ "$(cd "$G" && bash "$G/scripts/version.sh" current)" == "dev" ]]
[[ "$(cd "$G" && bash "$G/scripts/version.sh" semver)" == "0.0.0" ]]
[[ "$(cd "$G" && bash "$G/scripts/version.sh" next 2026.04.19)" == "v2026.04.19.1" ]]
[[ -z "$(cd "$G" && bash "$G/scripts/version.sh" released-at HEAD)" ]]

git -C "$G" tag v2026.04.19.1
[[ "$(cd "$G" && bash "$G/scripts/version.sh" current)" == "2026.04.19.1" ]]
[[ "$(cd "$G" && bash "$G/scripts/version.sh" describe)" == "2026.04.19.1" ]]
[[ "$(cd "$G" && bash "$G/scripts/version.sh" semver)" == "2026.419.1" ]]
[[ "$(cd "$G" && bash "$G/scripts/version.sh" next 2026.04.19)" == "v2026.04.19.2" ]]
[[ "$(cd "$G" && bash "$G/scripts/version.sh" released-at "$c1")" == "v2026.04.19.1" ]]

echo two > "$G/file"
git -C "$G" add file
git -C "$G" commit -m "c2" -q
[[ "$(cd "$G" && bash "$G/scripts/version.sh" describe)" == 2026.04.19.1+1.g* ]]
[[ -z "$(cd "$G" && bash "$G/scripts/version.sh" released-at HEAD)" ]]

# A malformed tag matching the coarse glob must never mask a valid release tag:
git -C "$G" tag v2026.04.19.2oops
git -C "$G" tag v2026.04.19.1oops "$c1"
[[ "$(cd "$G" && bash "$G/scripts/version.sh" current)" == "2026.04.19.1" ]]
[[ "$(cd "$G" && bash "$G/scripts/version.sh" describe)" == 2026.04.19.1+1.g* ]]
[[ "$(cd "$G" && bash "$G/scripts/version.sh" released-at "$c1")" == "v2026.04.19.1" ]]
[[ -z "$(cd "$G" && bash "$G/scripts/version.sh" released-at HEAD)" ]]
git -C "$G" tag -d v2026.04.19.2oops v2026.04.19.1oops >/dev/null

filtered="$(printf 'v2026.04.19.2\nnot-a-tag\nv2026.04.19.10\nv2026.04.19.1\n' | bash "$G/scripts/version.sh" filter)"
[[ "$filtered" == $'v2026.04.19.1\nv2026.04.19.2\nv2026.04.19.10' ]]

# ── 2. scripts/release-push-rejection.sh ───────────────────────────────
printf ' ! [rejected]        v2026.04.19.1 -> v2026.04.19.1 (already exists)\n' > "$T/push.log"
[[ "$(bash "$REPO/scripts/release-push-rejection.sh" "$T/push.log")" == "contention" ]]
# shellcheck disable=SC2016
printf ' ! [remote rejected] main -> v2026.04.19.1 (refusing to allow a GitHub App to create or update workflow `.github/workflows/ci.yml` without `workflows` permission)\n' > "$T/push.log"
[[ "$(bash "$REPO/scripts/release-push-rejection.sh" "$T/push.log")" == "workflow-permission" ]]
printf 'remote: Permission to ElcanoTek/auth.git denied\n' > "$T/push.log"
[[ "$(bash "$REPO/scripts/release-push-rejection.sh" "$T/push.log")" == "other" ]]

# ── 3. scripts/retry-transient.sh ──────────────────────────────────────
mkdir -p "$T/ghbin"
cat > "$T/ghbin/sleep" <<'STUB'
#!/usr/bin/env bash
exit 0
STUB
chmod 0755 "$T/ghbin/sleep"

ATTEMPTS="$T/attempts"
echo 0 > "$ATTEMPTS"
PATH="$T/ghbin:$PATH" bash "$REPO/scripts/retry-transient.sh" bash -c '
  n=$(( $(cat "'"$ATTEMPTS"'") + 1 ))
  echo "$n" > "'"$ATTEMPTS"'"
  if [[ "$n" -lt 3 ]]; then
    echo "HTTP 503 Service Unavailable" >&2
    exit 1
  fi
'
[[ "$(cat "$ATTEMPTS")" == "3" ]]

echo 0 > "$ATTEMPTS"
if PATH="$T/ghbin:$PATH" bash "$REPO/scripts/retry-transient.sh" bash -c '
  n=$(( $(cat "'"$ATTEMPTS"'") + 1 ))
  echo "$n" > "'"$ATTEMPTS"'"
  echo "invalid flag: --nonexistent" >&2
  exit 2
' 2>/dev/null; then
  echo "expected non-transient error to fail" >&2
  exit 1
fi
[[ "$(cat "$ATTEMPTS")" == "1" ]]

# ── 4. scripts/release-newer-published.sh ──────────────────────────────
c2="$(git -C "$G" rev-parse HEAD)"
cat > "$T/ghbin/gh" <<'STUB'
#!/usr/bin/env bash
if [[ "${1:-}" == "release" && "${2:-}" == "list" ]]; then
  printf 'v2026.04.19.1\nv2026.04.19.2\nv2026.04.19.3\n'
  exit 0
fi
if [[ "${1:-}" == "release" && "${2:-}" == "view" && "${3:-}" == "v2026.04.19.3" ]]; then
  printf 'true\n'
  exit 0
fi
exit 1
STUB
chmod 0755 "$T/ghbin/gh"
out="$(PATH="$T/ghbin:$PATH" bash "$REPO/scripts/release-newer-published.sh" v2026.04.19.2)"
[[ "$out" == "v2026.04.19.3" ]]

# ── 5. scripts/lib/release.sh ──────────────────────────────────────────
# shellcheck disable=SC1091
. "$REPO/scripts/lib/release.sh"

auth_release_older v2026.04.19.1 v2026.04.19.2
auth_release_older v2026.04.19.2 v2026.04.19.10
if auth_release_older v2026.04.19.2 v2026.04.19.1; then
  echo "expected v2026.04.19.2 not to be older than v2026.04.19.1" >&2
  exit 1
fi

# Set up a local file:// release mirror and a fake cosign binary whose digest
# is pinned in a test lockfile.
REL="$T/releases"
TAG="v2026.04.19.2"
DL="$REL/download/$TAG"
mkdir -p "$DL"

FAKE_COSIGN_SRC="$T/fake-cosign"
cat > "$FAKE_COSIGN_SRC" <<'COSIGN'
#!/usr/bin/env bash
set -euo pipefail
bundle=""
blob=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    verify-blob) shift ;;
    --bundle) bundle="$2"; shift 2 ;;
    --certificate-identity|--certificate-oidc-issuer) shift 2 ;;
    *) blob="$1"; shift ;;
  esac
done
[[ -n "$bundle" && -f "$bundle" && -n "$blob" && -f "$blob" ]] || exit 1
want="$(cat "$bundle")"
got="sig:$(sha256sum "$blob" | awk '{print $1}')"
[[ "$want" == "$got" ]]
COSIGN
chmod 0755 "$FAKE_COSIGN_SRC"
cosign_sha="$(sha256sum "$FAKE_COSIGN_SRC" | awk '{print $1}')"

LOCK="$T/cosign.lock"
cat > "$LOCK" <<EOF
version v3.1.4
linux/amd64 $cosign_sha
linux/arm64 $cosign_sha
EOF

arch="$(auth_release_arch)"
for b in "auth-server-linux-$arch" "auth-admin-linux-$arch"; do
  { printf '\x7fELF'; printf 'binary-%s-%s\n' "$b" "$c2"; } > "$DL/$b"
  printf 'sig:%s\n' "$(sha256sum "$DL/$b" | awk '{print $1}')" > "$DL/$b.sigstore.json"
done
server_sha="$(sha256sum "$DL/auth-server-linux-$arch" | awk '{print $1}')"
admin_sha="$(sha256sum "$DL/auth-admin-linux-$arch" | awk '{print $1}')"

cat > "$DL/release.json" <<EOF
{
  "schema": 1,
  "tag": "$TAG",
  "version": "2026.4.19-2",
  "commit": "$c2",
  "built_at": "2026-04-19T00:00:00Z",
  "binaries": {
    "auth-server-linux-$arch": { "sha256": "$server_sha" },
    "auth-admin-linux-$arch": { "sha256": "$admin_sha" }
  }
}
EOF
(
  cd "$DL"
  sha256sum "auth-server-linux-$arch" "auth-admin-linux-$arch" release.json > SHA256SUMS
)
printf 'sig:%s\n' "$(sha256sum "$DL/SHA256SUMS" | awk '{print $1}')" > "$DL/SHA256SUMS.sigstore.json"
printf '{"tag_name": "%s"}\n' "$TAG" > "$REL/latest.json"

export AUTH_RELEASE_BASE_URL="file://$REL/download"
export AUTH_RELEASE_LATEST_URL="file://$REL/latest.json"
export AUTH_COSIGN_LOCK="$LOCK"
COSIGN_CACHE="$T/cosign-cache"
mkdir -p "$COSIGN_CACHE" && chmod 0700 "$COSIGN_CACHE"
# Pre-populate cache and verify digest checking works:
cp "$FAKE_COSIGN_SRC" "$COSIGN_CACHE/cosign-v3.1.4-linux-$arch"
chmod 0755 "$COSIGN_CACHE/cosign-v3.1.4-linux-$arch"

[[ "$(auth_release_latest_tag)" == "$TAG" ]]

[[ "$(auth_release_json_field "$DL/release.json" tag)" == "$TAG" ]]
[[ "$(auth_release_json_field "$DL/release.json" commit)" == "$c2" ]]
[[ "$(auth_release_json_sha "$DL/release.json" "auth-server-linux-$arch")" == "$server_sha" ]]
[[ -z "$(auth_release_json_sha "$DL/release.json" auth-server-linux-none)" ]]

# stage NAME prints a fresh 0700 staging directory.
stage() { mkdir -p "$T/$1" && chmod 0700 "$T/$1" && printf '%s' "$T/$1"; }
# refused NAME MESSAGE: fetching $TAG must fail with MESSAGE and leave no
# binary behind. A cache of its own, or the verified copy would stand in.
refused() {
  local dir out cache="$T/cache-$1"
  dir="$(stage "stage-$1")"
  mkdir -p "$cache" && chmod 0700 "$cache"
  cp -p "$FAKE_COSIGN_SRC" "$cache/cosign-v3.1.4-linux-$arch"
  if out="$(auth_release_fetch "$TAG" "$dir" "$cache" 2>&1)"; then
    echo "expected $1 to be refused" >&2
    exit 1
  fi
  [[ "$out" == *"$2"* ]] || { printf '%s refused for another reason: %s\n' "$1" "$out" >&2; exit 1; }
  [[ ! -e "$dir/bin/auth-server" && ! -e "$dir/bin/auth-admin" && ! -e "$dir/release.json" ]]
  [[ ! -e "$cache/releases/$TAG" && -z "$(find "$cache" -name '.fetch.*' -print -quit)" ]]
}
sign() { printf 'sig:%s\n' "$(sha256sum "$1" | awk '{print $1}')" > "$1.sigstore.json"; }
# resum rewrites and signs SHA256SUMS, as a compromised upload with a valid
# signature over the sums would.
resum() {
  (cd "$DL" && sha256sum "auth-server-linux-$arch" "auth-admin-linux-$arch" release.json > SHA256SUMS)
  sign "$DL/SHA256SUMS"
}

# Fetch both binaries and the manifest into a 0700 staging directory:
FETCH_STAGE="$(stage fstage)"
auth_release_fetch "$TAG" "$FETCH_STAGE" "$COSIGN_CACHE" >/dev/null
cmp -s "$FETCH_STAGE/bin/auth-server" "$DL/auth-server-linux-$arch"
cmp -s "$FETCH_STAGE/bin/auth-admin" "$DL/auth-admin-linux-$arch"
cmp -s "$FETCH_STAGE/release.json" "$DL/release.json"
[[ -x "$FETCH_STAGE/bin/auth-server" && -z "$(find "$COSIGN_CACHE" -name '.fetch.*' -print -quit)" ]]

if auth_release_fetch main "$FETCH_STAGE" "$COSIGN_CACHE" 2>/dev/null; then
  echo "expected a name that is not a release tag to be refused" >&2
  exit 1
fi

# Non-0700 parent directory must be refused:
BAD_PARENT="$T/badparent"
BAD_STAGE="$BAD_PARENT/stage"
mkdir -p "$BAD_STAGE" && chmod 0777 "$BAD_PARENT"
if auth_release_fetch "$TAG" "$BAD_STAGE" "$COSIGN_CACHE" 2>/dev/null; then
  echo "expected staging directory under 0777 parent to be refused" >&2
  exit 1
fi

cp -a "$DL" "$T/good-dl"
restore_dl() { rm -rf "$DL"; cp -a "$T/good-dl" "$DL"; }

echo tampered >> "$DL/auth-server-linux-$arch"
refused tampered-binary "does not match the signed SHA256SUMS"
restore_dl

sed -i "s/$c2/$c1/" "$DL/release.json"
refused tampered-manifest "release.json does not match the signed SHA256SUMS"
restore_dl

echo '# edited' >> "$DL/SHA256SUMS"
refused unsigned-sums "SHA256SUMS"
restore_dl

# A valid release served under another tag (a replayed older one):
sed -i "s/$TAG/v2026.04.19.1/" "$DL/release.json"; resum
refused replayed-release "does not name $TAG"
restore_dl

# Signed sums and manifest that disagree about a binary:
echo other >> "$DL/auth-admin-linux-$arch"; sign "$DL/auth-admin-linux-$arch"; resum
refused disagreeing-metadata "do not agree on auth-admin-linux-$arch"
restore_dl

# Either binary's own signature missing or wrong:
for b in auth-server auth-admin; do
  echo 'sig:0' > "$DL/$b-linux-$arch.sigstore.json"
  refused "bad-signature-$b" "$b-linux-$arch"
  rm "$DL/$b-linux-$arch.sigstore.json"
  refused "no-signature-$b" "could not download $b-linux-$arch"
  restore_dl
done

# A cosign that is not the pinned build is never run:
mkdir -p "$T/cosign-dl" && printf '#!/bin/sh\nexit 0\n' > "$T/cosign-dl/cosign-linux-$arch"
mkdir -p "$T/cache-nocosign" && chmod 0700 "$T/cache-nocosign"
if out="$(AUTH_COSIGN_URL="file://$T/cosign-dl" auth_release_fetch "$TAG" "$(stage nocosign)" "$T/cache-nocosign" 2>&1)"; then
  echo "expected an unpinned cosign to be refused" >&2
  exit 1
fi

# If GitHub prunes an older release object, a previously installed release in
# $COSIGN_CACHE/releases/$TAG remains installable for a rollback, and is
# verified again:
mv "$DL" "$T/pruned-dl"
CACHED_STAGE="$(stage cstage)"
auth_release_fetch "$TAG" "$CACHED_STAGE" "$COSIGN_CACHE" >/dev/null 2>&1
cmp -s "$CACHED_STAGE/bin/auth-server" "$T/pruned-dl/auth-server-linux-$arch"
cp -p "$COSIGN_CACHE/releases/$TAG/auth-admin-linux-$arch" "$T/cached-admin"
echo tampered >> "$COSIGN_CACHE/releases/$TAG/auth-admin-linux-$arch"
if auth_release_fetch "$TAG" "$(stage tcstage)" "$COSIGN_CACHE" 2>/dev/null; then
  echo "expected a tampered cached release to be refused" >&2
  exit 1
fi
cp -p "$T/cached-admin" "$COSIGN_CACHE/releases/$TAG/auth-admin-linux-$arch"
mv "$T/pruned-dl" "$DL"

# The newest five releases are kept, the one just fetched always:
for n in 3 4 5 6 7 10; do mkdir -p "$COSIGN_CACHE/releases/v2026.04.19.$n"; done
auth_release_fetch "$TAG" "$(stage rstage)" "$COSIGN_CACHE" >/dev/null
kept="$(cd "$COSIGN_CACHE/releases" && printf '%s ' v*)"
[[ "$kept" == "v2026.04.19.10 v2026.04.19.2 v2026.04.19.4 v2026.04.19.5 v2026.04.19.6 v2026.04.19.7 " ]] \
  || { echo "unexpected releases kept: $kept" >&2; exit 1; }

# ── 6. GitHub token ────────────────────────────────────────────────────
# Only api.github.com gets it, on stdin; the curl stub records what it saw.
mkdir -p "$T/curlbin"
cat > "$T/curlbin/curl" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$CURL_LOG.args"
[[ "$*" != *'-H @-'* ]] || cat >> "$CURL_LOG.stdin"
case "${*: -1}" in
  https://api.github.com/*) printf '{"tag_name":"v2026.04.19.2","name":"x"}' ;;
  *) exit 22 ;;
esac
STUB
chmod 0755 "$T/curlbin/curl"
export CURL_LOG="$T/curl"
(
  unset AUTH_RELEASE_LATEST_URL AUTH_RELEASE_BASE_URL
  export PATH="$T/curlbin:$PATH"
  [[ "$(auth_release_latest_tag)" == "$TAG" ]]
  [[ ! -e "$CURL_LOG.stdin" ]]
  export GITHUB_TOKEN=tok_test_value
  [[ "$(auth_release_latest_tag)" == "$TAG" ]]
  [[ "$(cat "$CURL_LOG.stdin")" == "Authorization: Bearer tok_test_value" ]]
  rm "$CURL_LOG.stdin"
  # The assets are public and redirect to storage hosts: no token at all.
  if auth_release_get "$(auth_release_base_url)/$TAG/release.json" "$T/none" 1000; then exit 1; fi
  AUTH_RELEASE_LATEST_URL=https://api.github.com.example.com/x auth_release_latest_tag >/dev/null 2>&1 || true
  [[ ! -e "$CURL_LOG.stdin" ]]
  if GITHUB_TOKEN=$'bad\nHeader: x' auth_release_latest_tag 2>/dev/null; then exit 1; fi
) || { echo "GitHub token handling failed" >&2; exit 1; }
if grep -q 'tok_test_value\|Bearer' "$CURL_LOG.args"; then
  echo "a token reached curl's arguments" >&2
  exit 1
fi
grep -q 'https://github.com/ElcanoTek/auth/releases/download/' "$CURL_LOG.args"
if grep -v -- '--proto =https --proto-redir =https' "$CURL_LOG.args"; then
  echo "an https download could leave https" >&2
  exit 1
fi

# ── 7. no git and no source checkout on the box ────────────────────────
# git is allowed for the client bundle alone (bundle_git / layout_bundle_git,
# and bootstrap's clone of a bundle URL).
if grep -vE '^[[:space:]]*#' "$REPO/install.sh" "$REPO/scripts/update.sh" "$REPO/scripts/doctor.sh" "$REPO/scripts/lib/release.sh" \
  | grep -E '\b(git|go|npm|node) (-C|-c|clone|fetch|pull|checkout|build|install|rev-parse|ls-remote)\b'; then
  echo "an operator script uses git or a compiler" >&2
  exit 1
fi

echo "release unit tests passed"
