#!/usr/bin/env bash
# scripts/lib/caddyfile.sh — render /etc/caddy/Caddyfile from deploy/Caddyfile.
#
# Sourced by bootstrap.sh. Prints the template with auth.example.com replaced
# by HOST and, when EMAIL is set, `email EMAIL` added inside the template's
# global options block (the first line that is exactly `{`). Caddy accepts
# only one global block and it must come first, so the ACME contact goes into
# the existing one rather than a second block in front of it.

# auth_caddyfile_render TEMPLATE HOST [EMAIL]
auth_caddyfile_render() {
  local template="$1" host="$2" email="${3:-}"
  sed "s/auth\.example\.com/$host/" "$template" |
    awk -v email="$email" '
      { print }
      !global && $0 == "{" {
        global = 1
        if (email != "") printf "\temail %s\n", email
      }
      END { if (!global) exit 1 }
    '
}
