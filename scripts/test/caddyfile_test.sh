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

echo "== an older release's template (global block commented out) still gets one, first"
cat > "$TMP/Caddyfile.old" <<'CADDY'
# Sample Caddyfile for auth-server.

# {
#     email ops@example.com    # Let's Encrypt contact (expiry warnings)
# }

auth.example.com {
	reverse_proxy 127.0.0.1:9000
}
CADDY
for email in "" ops@northwind.test; do
  out="$(auth_caddyfile_render "$TMP/Caddyfile.old" auth.northwind.test "$email")"
  want=$'{\n'"${email:+$'\temail '"$email"$'\n'}$servers"$'\n\nauth.northwind.test {'
  [[ "$out" == *"$want"* ]] || fail "email '$email': no global block before the site:"$'\n'"$out"
  [[ "$(grep -c '^{$' <<<"$out")" -eq 1 ]] || fail "email '$email': more than one global block"
  [[ "$(head -n 1 <<<"$out")" == "# Sample Caddyfile for auth-server." ]] || fail "leading comments not kept first"
done

echo "== the shipped template is not given a second servers option"
out="$(auth_caddyfile_render "$REPO/deploy/Caddyfile" auth.northwind.test "")"
[[ "$(grep -c 'protocols' <<<"$out")" -eq 1 ]] || fail "protocols rendered more than once"

echo "== bootstrap loads every library before it replaces the installed ones"
# shellcheck disable=SC2016  # a literal $SCRIPT_DIR in the pattern
last_source="$(grep -n '^ *\. "\$[A-Z_]*/.*\.sh"$' "$REPO/scripts/bootstrap.sh" | tail -n 1 | cut -d: -f1)"
replace_line="$(grep -n '^layout_install_operator ' "$REPO/scripts/bootstrap.sh" | head -n 1 | cut -d: -f1)"
# shellcheck disable=SC2016
grep -q '^\. "\$SCRIPT_DIR/lib/caddyfile.sh"$' "$REPO/scripts/bootstrap.sh" || fail "bootstrap does not load lib/caddyfile.sh"
[[ -n "$last_source" && -n "$replace_line" && "$last_source" -lt "$replace_line" ]] ||
  fail "a library is sourced after the operator files are replaced (line ${last_source:-none} vs ${replace_line:-none})"

echo "== a template with no directives is refused"
printf '# nothing here\n' > "$TMP/Caddyfile"
if auth_caddyfile_render "$TMP/Caddyfile" auth.northwind.test "" >/dev/null; then
  fail "render accepted a template with no site"
fi

echo "PASS"
