# shellcheck shell=bash
# scripts/lib/release.sh — signed release download and verification for auth.
# Sourced by bootstrap.sh, update.sh and doctor.sh. install.sh carries this
# file verbatim between its markers, because it runs before a box has any
# file; scripts/test/install_test.sh fails when the two differ.
#
# Checks, in order, before either binary is used (neither is chmod +x until
# they pass): the cosign used is the pinned build (sha256 in cosign.lock),
# SHA256SUMS carries a keyless Sigstore OIDC signature by auth's release
# workflow on main, release.json matches the signed sums and names the
# requested tag, auth-server-linux-<arch> and auth-admin-linux-<arch> match
# the sha256 in both signed files, and each binary itself carries a valid
# signature by the release workflow identity. There is no unverified fallback.
#
# The repository is public, so no credential is needed. GITHUB_TOKEN or
# GH_TOKEN, when set, goes to api.github.com only (it raises the rate limit):
# on curl's stdin, never in argv, and never to the hosts the assets come from.
#
# Needs: curl, sha256sum, awk. Not git, not Go, not jq.

AUTH_RELEASE_REPO="ElcanoTek/auth"
AUTH_RELEASE_IDENTITY="https://github.com/ElcanoTek/auth/.github/workflows/release.yml@refs/heads/main"
AUTH_RELEASE_ISSUER="https://token.actions.githubusercontent.com"

# Download ceilings: a hostile or broken server cannot fill the disk. curl
# enforces --max-filesize on the advertised length and, for a body without one,
# aborts once the transfer passes it.
AUTH_RELEASE_MAX_META=$((4 << 20))
AUTH_RELEASE_MAX_BINARY=$((256 << 20))

# auth_release_curl URL ARGS... — curl with this file's time bounds. An https
# URL stays https across redirects.
auth_release_curl() {
  local url="$1" proto=()
  shift
  [[ "$url" != https://* ]] || proto=(--proto '=https' --proto-redir '=https')
  curl -fsSL "${proto[@]}" --connect-timeout 15 --speed-limit 1024 --speed-time 30 --retry 3 "$@" "$url"
}

# auth_release_get URL OUT MAX — download URL to OUT (0600) under a size
# ceiling and time bounds; a failed or oversized transfer leaves no partial file behind.
auth_release_get() {
  local url="$1" out="$2" max="$3"
  rm -f "$out"
  if ! auth_release_curl "$url" --max-time 300 --max-filesize "$max" -o "$out"; then
    rm -f "$out"
    return 1
  fi
  if [[ "$(stat -c %s "$out" 2>/dev/null || echo 0)" -gt "$max" ]]; then
    rm -f "$out"
    echo "${url##*/} is larger than ${max} bytes — refusing it" >&2
    return 1
  fi
  chmod 0600 "$out"
}

# auth_release_is_tag NAME — NAME is a release tag, vYYYY.MM.DD.N.
auth_release_is_tag() {
  [[ "$1" =~ ^v[0-9]{4}\.[0-9]{2}\.[0-9]{2}\.[1-9][0-9]*$ ]]
}

# auth_release_arch — this box's release architecture (amd64|arm64), or fail.
auth_release_arch() {
  case "${AUTH_RELEASE_ARCH:-$(uname -m)}" in
    x86_64|amd64)  printf 'amd64' ;;
    aarch64|arm64) printf 'arm64' ;;
    *) echo "no auth release is published for $(uname -m) (amd64 and arm64 are)" >&2; return 1 ;;
  esac
}

auth_release_base_url() {
  printf '%s' "${AUTH_RELEASE_BASE_URL:-https://github.com/${AUTH_RELEASE_REPO}/releases/download}"
}

# auth_release_latest_tag — the newest PUBLISHED release (its assets are
# uploaded before the release object is published, so this never names a
# release that is still building).
auth_release_latest_tag() {
  local url json tag token="${GITHUB_TOKEN:-${GH_TOKEN:-}}"
  local args=(--max-time 30 --max-filesize "$AUTH_RELEASE_MAX_META" -H 'Accept: application/vnd.github+json')
  url="${AUTH_RELEASE_LATEST_URL:-https://api.github.com/repos/${AUTH_RELEASE_REPO}/releases/latest}"
  if [[ -n "$token" && "$url" == https://api.github.com/* ]]; then
    [[ "$token" =~ ^[A-Za-z0-9_.-]+$ ]] || { echo "GITHUB_TOKEN/GH_TOKEN is not a GitHub token (unexpected characters)" >&2; return 1; }
    json="$(auth_release_curl "$url" "${args[@]}" -H @- <<<"Authorization: Bearer ${token}")" || return 1
  else
    json="$(auth_release_curl "$url" "${args[@]}")" || return 1
  fi
  # Pretty-printed or compact JSON alike (no jq on the box).
  tag="$(grep -o '"tag_name"[[:space:]]*:[[:space:]]*"[^"]*"' <<<"$json" | head -n1 | sed 's/.*"\([^"]*\)"$/\1/')" || true
  auth_release_is_tag "$tag" || { echo "unexpected latest release tag: ${tag:-none}" >&2; return 1; }
  printf '%s' "$tag"
}

# auth_release_private_dir DIR — DIR is a directory owned by this user, mode
# 0700, and every directory above it is owned by root or this user and is
# either closed to group/other writes or sticky (others cannot rename an entry
# they do not own).
auth_release_private_dir() {
  local dir me owner mode p
  dir="$(readlink -f "$1")" || return 1
  me="$(id -u)"
  read -r owner mode < <(stat -c '%u %a' "$dir") || return 1
  if [[ ! -d "$dir" || -L "$dir" || "$owner" != "$me" || "$mode" != "700" ]]; then
    echo "staging dir $dir must be a directory owned by uid $me with mode 0700 — refusing it" >&2
    return 1
  fi
  p="$dir"
  while [[ "$p" != "/" ]]; do
    p="$(dirname "$p")"
    read -r owner mode < <(stat -c '%u %a' "$p") || return 1
    if [[ "$owner" != "0" && "$owner" != "$me" ]]; then
      echo "staging dir $dir sits under $p, owned by uid $owner — another user could replace it" >&2
      return 1
    fi
    # %a is octal: 4 digits when a special bit is set (1777 = sticky).
    if (( (8#$mode & 8#022) != 0 && (8#$mode & 8#1000) == 0 )); then
      echo "staging dir $dir sits under $p (mode $mode), which others can write to — they could replace it" >&2
      return 1
    fi
  done
}

# auth_release_cosign CACHE_DIR — print the path of the pinned cosign,
# downloading it when the cached copy is absent or not the pinned bytes. The
# digest in cosign.lock (beside lib/) is checked on every call.
auth_release_cosign() {
  local cache="$1" lock arch ver want path tmp
  lock="${AUTH_COSIGN_LOCK:-$(dirname -- "${BASH_SOURCE[0]:-}")/../cosign.lock}"
  [[ -r "$lock" ]] || { echo "missing $lock" >&2; return 1; }
  arch="$(auth_release_arch)" || return 1
  ver="$(awk '$1=="version"{print $2}' "$lock")"
  want="$(awk -v k="linux/$arch" '$1==k{print $2}' "$lock")"
  [[ -n "$ver" && ${#want} -eq 64 ]] || { echo "cosign.lock has no pin for linux/$arch" >&2; return 1; }
  install -d -m 0700 "$cache" && chmod 0700 "$cache" || return 1
  # A program is executed from here after its digest is checked by path, so
  # nobody else may be able to swap it in between.
  auth_release_private_dir "$cache" || return 1
  path="$cache/cosign-${ver}-linux-${arch}"
  if [[ -f "$path" ]] && [[ "$(sha256sum "$path" | awk '{print $1}')" == "$want" ]]; then
    printf '%s' "$path"; return 0
  fi
  tmp="${path}.download"
  auth_release_get "${AUTH_COSIGN_URL:-https://github.com/sigstore/cosign/releases/download/${ver}}/cosign-linux-${arch}" "$tmp" "$AUTH_RELEASE_MAX_BINARY" || return 1
  if [[ "$(sha256sum "$tmp" | awk '{print $1}')" != "$want" ]]; then
    rm -f "$tmp"
    echo "downloaded cosign ${ver} does not match the digest pinned in cosign.lock — refusing to run it" >&2
    return 1
  fi
  chmod 0755 "$tmp" && mv -f "$tmp" "$path" && printf '%s' "$path"
}

# auth_release_verify_blob COSIGN FILE — FILE's .sigstore.json bundle must be
# a signature by the release identity.
auth_release_verify_blob() {
  local cosign="$1" file="$2" extra=()
  [[ -f "${file}.sigstore.json" ]] || { echo "no signature for ${file##*/} — refusing an unsigned release" >&2; return 1; }
  [[ -n "${AUTH_SIGSTORE_TRUSTED_ROOT:-}" ]] && extra=(--trusted-root "$AUTH_SIGSTORE_TRUSTED_ROOT")
  "$cosign" verify-blob --bundle "${file}.sigstore.json" \
    --certificate-identity "$AUTH_RELEASE_IDENTITY" \
    --certificate-oidc-issuer "$AUTH_RELEASE_ISSUER" "${extra[@]}" "$file" >/dev/null 2>&1 \
    || { echo "signature verification FAILED for ${file##*/} (signer must be ${AUTH_RELEASE_IDENTITY})" >&2; return 1; }
}

# auth_release_older TAG VERSION — TAG (vYYYY.MM.DD.N) is older than VERSION
# ([v]YYYY.MM.DD.N[+…]). An unstamped version (dev…) compares as nothing: not
# a downgrade.
auth_release_older() {
  local t="${1#v}" c="${2#v}"
  c="${c%%[+ ]*}"
  [[ "$c" =~ ^[0-9]{4}\.[0-9]{2}\.[0-9]{2}\.[0-9]+$ ]] || return 1
  [[ "$t" != "$c" && "$(printf 'v%s\nv%s\n' "$t" "$c" | sort -t. -k1.2,1n -k2,2n -k3,3n -k4,4n | head -n1)" == "v$t" ]]
}

# auth_release_get_or_cached URL CACHE_FILE OUT MAX — fetch URL via
# auth_release_get; if the remote asset is unavailable (e.g. a release older
# than GitHub's 20-release retention window) and CACHE_FILE exists in the local
# private release cache, copy it to OUT (0600). AUTH_RELEASE_PREFER_CACHE=1
# (install.sh, for the bootstrap it starts) looks in the cache first. The
# caller runs the full Sigstore and SHA-256 verification either way.
auth_release_get_or_cached() {
  local url="$1" cached="$2" out="$3" max="$4"
  if [[ "${AUTH_RELEASE_PREFER_CACHE:-0}" == 1 ]] && auth_release_from_cache "$cached" "$out" "$max"; then
    return 0
  fi
  auth_release_get "$url" "$out" "$max" || auth_release_from_cache "$cached" "$out" "$max"
}

auth_release_from_cache() {
  local cached="$1" out="$2" max="$3"
  [[ -f "$cached" && ! -L "$cached" ]] || return 1
  auth_release_private_dir "$(dirname "$cached")" 2>/dev/null || return 1
  [[ "$(stat -c %s "$cached" 2>/dev/null || echo 0)" -le "$max" ]] || return 1
  if cp -f --no-preserve=ownership "$cached" "$out" && chmod 0600 "$out"; then return 0; fi
  rm -f "$out"
  return 1
}

# auth_release_json_field FILE KEY — a top-level string of release.json.
auth_release_json_field() {
  sed -nE "s/^[[:space:]]*\"$2\"[[:space:]]*:[[:space:]]*\"([^\"]*)\",?[[:space:]]*\$/\1/p" "$1" 2>/dev/null | head -n1
}

# auth_release_json_sha FILE ASSET — the sha256 release.json records for ASSET.
auth_release_json_sha() {
  tr -d '[:space:]' <"$1" 2>/dev/null | grep -oE "\"$2\":\{\"sha256\":\"[0-9a-f]{64}\"" | head -n1 | grep -oE '[0-9a-f]{64}' || true
}

# auth_release_sum FILE NAME — the sha256 SHA256SUMS records for NAME.
auth_release_sum() {
  awk -v n="$2" '$2==n || $2=="*"n {print $1; exit}' "$1"
}

# auth_release_fetch TAG DIR CACHE — download and verify TAG's binaries
# (auth-server and auth-admin) for this box; copy the verified files into DIR
# (a private 0700 dir, see auth_release_private_dir) with the binaries
# installed at DIR/bin/auth-server and DIR/bin/auth-admin and the signed
# release.json at DIR/release.json. Everything is downloaded and checked in a
# fresh private temp dir first; only bytes that passed are copied out, and DIR
# is checked before and after.
auth_release_fetch() {
  local tag="$1" dir="$2" cache="$3" tmp rc=0
  auth_release_is_tag "$tag" || { echo "not a release tag: $tag" >&2; return 1; }
  install -d -m 0700 "$dir" "$cache" && chmod 0700 "$dir" "$cache" || return 1
  auth_release_private_dir "$dir" && auth_release_private_dir "$cache" || return 1
  tmp="$(mktemp -d "$cache/.fetch.XXXXXX")" || return 1
  auth_release_fetch_into "$tag" "$dir" "$cache" "$tmp" || rc=1
  rm -rf "$tmp"
  return "$rc"
}

# auth_release_fetch_into TAG DIR CACHE TMP — auth_release_fetch's body, so
# that every failure can simply return.
auth_release_fetch_into() {
  local tag="$1" dir="$2" cache="$3" tmp="$4" arch cosign base name bin asset want
  local meta=(SHA256SUMS SHA256SUMS.sigstore.json release.json) assets=()
  arch="$(auth_release_arch)" || return 1
  cosign="$(auth_release_cosign "$cache")" || return 1
  base="$(auth_release_base_url)/${tag}"

  # The signed metadata first; the binaries only once it has been verified.
  for name in "${meta[@]}"; do
    auth_release_get_or_cached "$base/$name" "$cache/releases/$tag/$name" "$tmp/$name" "$AUTH_RELEASE_MAX_META" \
      || { echo "could not download ${name} for ${tag}" >&2; return 1; }
  done
  auth_release_verify_blob "$cosign" "$tmp/SHA256SUMS" || return 1
  auth_release_matches "$tmp/release.json" "$(auth_release_sum "$tmp/SHA256SUMS" release.json)" || return 1
  [[ "$(auth_release_json_field "$tmp/release.json" tag)" == "$tag" ]] \
    || { echo "release.json does not name ${tag} — refusing a release served under another tag" >&2; return 1; }

  for bin in auth-server auth-admin; do
    asset="${bin}-linux-${arch}"
    assets+=("$asset" "${asset}.sigstore.json")
    want="$(auth_release_sum "$tmp/SHA256SUMS" "$asset")"
    [[ ${#want} -eq 64 && "$want" == "$(auth_release_json_sha "$tmp/release.json" "$asset")" ]] \
      || { echo "SHA256SUMS and release.json do not agree on ${asset} — refusing it" >&2; return 1; }
    if ! auth_release_get_or_cached "$base/$asset" "$cache/releases/$tag/$asset" "$tmp/$asset" "$AUTH_RELEASE_MAX_BINARY" \
      || ! auth_release_get_or_cached "$base/$asset.sigstore.json" "$cache/releases/$tag/$asset.sigstore.json" "$tmp/$asset.sigstore.json" "$AUTH_RELEASE_MAX_META"; then
      echo "could not download ${asset} and its signature for ${tag}" >&2
      return 1
    fi
    auth_release_matches "$tmp/$asset" "$want" || return 1
    auth_release_verify_blob "$cosign" "$tmp/$asset" || return 1
  done

  # Copy the verified bytes into the private staging dir, then re-hash the
  # copies: what callers run and install is exactly what was verified.
  install -d -m 0700 "$dir/bin" || return 1
  cp -f --no-preserve=ownership "$tmp/release.json" "$dir/release.json" && chmod 0600 "$dir/release.json" || return 1
  auth_release_matches "$dir/release.json" "$(auth_release_sum "$tmp/SHA256SUMS" release.json)" || return 1
  for bin in auth-server auth-admin; do
    cp -f --no-preserve=ownership "$tmp/${bin}-linux-${arch}" "$dir/bin/$bin" || return 1
    if ! auth_release_matches "$dir/bin/$bin" "$(auth_release_sum "$tmp/SHA256SUMS" "${bin}-linux-${arch}")" \
      || ! chmod 0755 "$dir/bin/$bin"; then
      rm -f "$dir/bin/auth-server" "$dir/bin/auth-admin"
      return 1
    fi
  done
  auth_release_private_dir "$dir" || return 1
  auth_release_retain "$tag" "$cache" "$tmp" "${meta[@]}" "${assets[@]}" || true
}

# auth_release_matches FILE SHA256 — FILE has exactly that digest.
auth_release_matches() {
  [[ ${#2} -eq 64 && "$(sha256sum "$1" | awk '{print $1}')" == "$2" ]] \
    || { echo "${1##*/} does not match the signed SHA256SUMS — refusing it" >&2; return 1; }
}

# auth_release_retain TAG CACHE FROM NAME... — keep the verified release under
# CACHE/releases/TAG, and only the newest 5 there, so that rolling back to the
# box's previous release works after GitHub prunes it (RETAIN=20).
auth_release_retain() {
  local tag="$1" cache="$2" from="$3" name old
  shift 3
  install -d -m 0700 "$cache/releases" "$cache/releases/$tag" || return 1
  for name in "$@"; do
    cp -f --no-preserve=ownership "$from/$name" "$cache/releases/$tag/$name" \
      && chmod 0600 "$cache/releases/$tag/$name" || return 1
  done
  while IFS= read -r old; do
    [[ -z "$old" || "$old" == "$tag" ]] || rm -rf "${cache:?}/releases/${old}"
  done < <(
    for name in "$cache/releases"/v*; do
      [[ ! -d "$name" ]] || basename "$name"
    done | sort -t. -k1.2,1n -k2,2n -k3,3n -k4,4n | head -n -5
  )
}
