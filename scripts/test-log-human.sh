#!/bin/sh
# Check the LOG_FORMAT=human rendering without root or Docker.
set -eu
repo_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
render() { jq -Rr --unbuffered -f "$repo_dir/scripts/log-human.jq"; }
fail() { echo "FAIL: $1" >&2; exit 1; }

out=$(printf '%s\n' '{"time":"2026-12-08T13:55:11.801Z","level":6,"msg":"ssh_connect","event_type":"ssh_connect","_user":"phd","_target_user":"root","_target_host":"192.0.2.1","_target_port":"22","_to":"group-PLEX","session_id":"08636f04-02f0","decision":"observe"}' | render)
[ "$out" = '2026-12-08 13:55:11 INFO  ssh_connect            user=phd target=root@192.0.2.1:22 to=group-PLEX session=08636f04' ] || fail "session event: $out"

out=$(printf '%s\n' '{"time":"2026-12-08T13:55:11Z","level":4,"event_type":"mfa_failure","msg":"mfa_failure","_event":"mfa_totp","_user":"a"}' | render)
[ "$out" = '2026-12-08 13:55:11 WARN  mfa_failure            method=mfa_totp user=a' ] || fail "application detail: $out"

# Remote input must not create lines or reach the terminal as an escape.
out=$(printf '%s\n' '{"level":4,"_mode":"ssh","_event":"invalid_user","_user":"a\u001b[2J\nERROR forged","short_message":"Invalid user"}' | render)
[ "$(printf '%s\n' "$out" | wc -l)" -eq 1 ] || fail 'forged line'
if printf '%s' "$out" | grep -q "$(printf '\033')"; then fail 'escape sequence'; fi

out=$(printf 'plain \033[31m text\n' | render)
[ "$out" = 'plain ?[31m text' ] || fail "plain line: $out"
for line in '42' '{"level":"x","_port":1}' '{broken'; do
  [ -n "$(printf '%s\n' "$line" | render)" ] || fail "dropped line: $line"
done
echo 'PASS: human log rendering keeps one sanitized line per record'
