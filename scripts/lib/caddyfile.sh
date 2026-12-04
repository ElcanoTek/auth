#!/usr/bin/env bash
# scripts/lib/caddyfile.sh — render /etc/caddy/Caddyfile from deploy/Caddyfile.
#
# Sourced by bootstrap.sh before it moves the checkout to the release it
# installs, so the function stays defined even when that release predates
# this file. Prints the template with auth.example.com replaced by HOST and
# one global options block first: the template's own (the first line that is
# exactly `{`), or, for an older template whose block is commented out, a new
# one inserted above its first directive. That block serves HTTP/1.1 and
# HTTP/2 only and, when EMAIL is set, carries `email EMAIL`. Caddy accepts
# only one global block and it must come first.

# auth_caddyfile_render TEMPLATE HOST [EMAIL]
auth_caddyfile_render() {
  local template="$1" host="$2" email="${3:-}"
  [[ -r "$template" ]] || return 1
  sed "s/auth\.example\.com/$host/" "$template" |
    awk -v email="$email" '
      { line[NR] = $0 }
      END {
        first = 0
        for (i = 1; i <= NR; i++) if (line[i] !~ /^[[:space:]]*(#|$)/) { first = i; break }
        if (!first) exit 1
        global = (line[first] == "{")
        has_protocols = 0
        if (global) {
          for (i = first + 1; i <= NR && line[i] != "}"; i++)
            if (line[i] ~ /^[[:space:]]*protocols[[:space:]]/) has_protocols = 1
        }
        for (i = 1; i <= NR; i++) {
          if (i == first && !global) {
            print "{"
            if (email != "") printf "\temail %s\n", email
            print "\tservers {\n\t\tprotocols h1 h2\n\t}\n}\n"
          }
          print line[i]
          if (i == first && global) {
            if (email != "") printf "\temail %s\n", email
            if (!has_protocols) print "\tservers {\n\t\tprotocols h1 h2\n\t}"
          }
        }
      }
    '
}
