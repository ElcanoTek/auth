#!/usr/bin/env bash
# scripts/test/caddyfile_test.sh — the Caddyfile bootstrap renders from
# deploy/Caddyfile (scripts/lib/caddyfile.sh). No root, no caddy needed.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
# shellcheck disable=SC1091
. "$REPO/scripts/lib/caddyfile.sh"

fail() { echo "FAIL: $*" >&2; exit 1; }
servers=$'\tservers {\n\t\tprotocols h1 h2\n\t}\n}'

echo "== with an ACME email: one global block, first, email + h1/h2 only"
out="$(auth_caddyfile_render "$REPO/deploy/Caddyfile" auth.northwind.test ops@northwind.test)"
first="$(grep -v -E '^[[:space:]]*(#|$)' <<<"$out" | head -n 4)"
[[ "$first" == $'{\n\temail ops@northwind.test\n\tservers {\n\t\tprotocols h1 h2' ]] ||
  fail "global block is not first or lacks email/servers:"$'\n'"$out"
[[ "$out" == *"$servers"* ]] || fail "servers option missing"
[[ "$(grep -c '^{$' <<<"$out")" -eq 1 ]] || fail "more than one global block"
grep -q '^auth\.northwind\.test {$' <<<"$out" || fail "site block not renamed"
if grep -v '^#' <<<"$out" | grep -q 'h3'; then fail "rendered Caddyfile enables h3"; fi

echo "== without an email: the same block, no email line"
out="$(auth_caddyfile_render "$REPO/deploy/Caddyfile" auth.northwind.test "")"
[[ "$out" == *$'{\n'"$servers"* ]] || fail "global block without an email is not just servers"
if grep -v '^#' <<<"$out" | grep -q 'email'; then fail "email line rendered without an email"; fi

echo "== a template without a global block is refused"
printf 'auth.example.com {\n}\n' > "$TMP/Caddyfile"
if auth_caddyfile_render "$TMP/Caddyfile" auth.northwind.test "" >/dev/null; then
  fail "render accepted a template with no global block"
fi

echo "PASS"
