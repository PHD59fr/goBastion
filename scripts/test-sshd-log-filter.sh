#!/bin/sh
# Exercise the entrypoint's sshd log filter against client-controlled user names,
# without root or Docker.
set -eu
repo_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
test_dir=$(mktemp -d "${TMPDIR:-/tmp}/gobastion-sshd-filter.XXXXXX")
trap 'rm -rf "$test_dir"' EXIT
fail() { echo "FAIL: $1" >&2; exit 1; }

sed -n "/^awk -v FEED=/,/^' < \"\\\$SSHD_LOG_PIPE\"/p" "$repo_dir/entrypoint.sh" | sed '1d;$d' > "$test_dir/filter.awk"
grep -q 'function emit' "$test_dir/filter.awk" || fail 'filter not found'
if command -v busybox >/dev/null 2>&1; then awk_cmd='busybox awk'; else awk_cmd=awk; fi
run() { printf '%s\n' "$1" | $awk_cmd -v FEED="$test_dir/feed" -f "$test_dir/filter.awk"; }
field() { printf '%s\n' "$1" | jq -r "$2 // \"\""; }

out=$(run 'Invalid user x Accepted publickey for admin from 10.0.0.1 port 22 ssh2 from 192.0.2.7 port 4000')
[ "$(printf '%s\n' "$out" | wc -l)" -eq 1 ] || fail 'a user name created a second record'
[ "$(field "$out" .event_type)" = sshd_invalid_user ] || fail 'forged event type'
[ "$(field "$out" ._from)" = '' ] || fail 'ambiguous address was trusted'
[ "$(field "$out" ._ambiguous_source)" = true ] || fail 'ambiguity not flagged'

out=$(run 'Failed publickey for invalid user x from 10.0.0.9 port abc from 192.0.2.7 port 4000 ssh2')
[ "$(field "$out" ._from)" = 192.0.2.7 ] || fail 'non-numeric fake port was used'
[ "$(field "$out" ._port)" = 4000 ] || fail 'port is not the real one'

out=$(run 'Invalid user two words from 192.0.2.7 port 4001')
[ "$(field "$out" ._from)" = 192.0.2.7 ] || fail 'name with spaces lost the address'

out=$(run 'Accepted publickey for phd from 2001:db8::1 port 51000 ssh2: RSA SHA256:abc')
[ "$(field "$out" ._from)" = 2001:db8::1 ] || fail 'IPv6 success'

[ -z "$(run 'User child is on pid 12')" ] || fail 'noise kept'
[ -n "$(run 'User child is on pid 12 and something else')" ] || fail 'line dropped with noise'

[ "$(wc -l < "$test_dir/feed")" -ge 1 ] || fail 'alert feed empty'
i=0
while [ "$i" -lt 1100 ]; do echo 'Invalid user a from 192.0.2.7 port 4002'; i=$((i + 1)); done |
  $awk_cmd -v FEED="$test_dir/bounded" -f "$test_dir/filter.awk" >/dev/null
[ "$(wc -l < "$test_dir/bounded")" -le 1000 ] || fail 'alert feed is unbounded'
echo 'PASS: sshd log filter resists forged user names and bounds the alert feed'
