#!/bin/sh
set -eu
umask 0007

# ── Signal handling ──────────────────────────────────────────────────────────
# When docker stop sends SIGTERM, clean up background processes and stop sshd.
TAIL_PID=""
SYNC_PID=""
SSHD_PID=""
AWK_PID=""
OBS_PID=""
AUDIT_PID=""
NOTIFY_PID=""
ALERT_FEED=""
ALERT_SYNC_FEED=""
LOG_PID=""
LOG_PIPE="/run/gobastion/log.pipe"
SSHD_LOG_PIPE="/run/gobastion/sshd.log"

drain_sessions() {
	timeout="${DRAIN_TIMEOUT_SECONDS:-30}"
	case "$timeout" in
		''|*[!0-9]*) timeout=30 ;;
	esac
	[ "$timeout" -gt 0 ] || return 0
	end=$(( $(date +%s) + timeout ))
	while [ "$(date +%s)" -lt "$end" ]; do
		active=0
		for status in /proc/[0-9]*/status; do
			[ -r "$status" ] || continue
			uid=
			while IFS='	 ' read -r key value _; do
				[ "$key" = "Uid:" ] && { uid=$value; break; }
			done < "$status" 2>/dev/null || continue
			case "$uid" in ''|*[!0-9]*) continue ;; esac
			if [ "$uid" -ge 1000 ] && [ "$uid" -lt 65000 ]; then
				active=1
				break
			fi
		done
		[ "$active" -eq 0 ] && return 0
		sleep 1
	done
	printf '{"version":"1.1","host":"%s","timestamp":%s,"level":4,"short_message":"drain timeout reached; stopping with active sessions","_mode":"system","_event":"shutdown_drain_timeout","event_type":"shutdown_drain_timeout","_timeout_seconds":%s}\n' \
		"${HOSTNAME:-goBastion}" "$(date +%s)" "$timeout"
}

cleanup() {
	status=${1:-0}
	trap - TERM INT EXIT
	rm -f /run/gobastion/sync.healthy
	printf '{"version":"1.1","host":"%s","timestamp":%s,"level":6,"short_message":"shutting down","_mode":"system","_event":"shutdown","event_type":"shutdown"}\n' \
		"${HOSTNAME:-goBastion}" "$(date +%s)"
	if [ -n "$SSHD_PID" ]; then
		kill -TERM "$SSHD_PID" 2>/dev/null || true
		printf '{"version":"1.1","host":"%s","timestamp":%s,"level":6,"short_message":"draining active sessions before shutdown","_mode":"system","_event":"shutdown_drain_start","event_type":"shutdown_drain_start"}\n' \
			"${HOSTNAME:-goBastion}" "$(date +%s)"
		drain_sessions
	fi
	[ -z "$SYNC_PID" ] || kill "$SYNC_PID" 2>/dev/null || true
	[ -z "$OBS_PID" ] || kill -TERM "$OBS_PID" 2>/dev/null || true
	[ -z "$AUDIT_PID" ] || kill -TERM "$AUDIT_PID" 2>/dev/null || true
	[ -z "$NOTIFY_PID" ] || kill -TERM "$NOTIFY_PID" 2>/dev/null || true
	[ -z "$TAIL_PID" ] || kill "$TAIL_PID" 2>/dev/null || true
	[ -z "$AWK_PID" ] || kill "$AWK_PID" 2>/dev/null || true
	[ -z "$SSHD_PID" ] || wait "$SSHD_PID" 2>/dev/null || true
	[ -z "$SYNC_PID" ] || wait "$SYNC_PID" 2>/dev/null || true
	[ -z "$OBS_PID" ] || wait "$OBS_PID" 2>/dev/null || true
	[ -z "$AUDIT_PID" ] || wait "$AUDIT_PID" 2>/dev/null || true
	[ -z "$TAIL_PID" ] || wait "$TAIL_PID" 2>/dev/null || true
	[ -z "$AWK_PID" ] || wait "$AWK_PID" 2>/dev/null || true
	rm -f "$SSHD_LOG_PIPE"
	if [ -n "$LOG_PID" ]; then
		# Close our end and give the formatter a bounded time to flush. A
		# leftover child may still hold the pipe, so do not wait for EOF.
		exec 1>&3 2>&4
		flush=0
		while kill -0 "$LOG_PID" 2>/dev/null && [ "$flush" -lt 10 ]; do
			flush=$((flush + 1))
			sleep 0.1
		done
		kill "$LOG_PID" 2>/dev/null || true
		rm -f "$LOG_PIPE"
	fi
	exit "$status"
}
trap 'cleanup 143' TERM
trap 'cleanup 130' INT
trap 'cleanup $?' EXIT

# ── Config ───────────────────────────────────────────────────────────────────
# Write bootstrap secrets for the root-only ForceCommand wrapper. It forwards
# them in the application's environment, then drops to the connected user.
mkdir -p /run/gobastion
chmod 700 /run/gobastion
# LOG_FORMAT=human renders the container output only. /goBastion.log and the
# default output stay structured JSON for collectors.
case "${LOG_FORMAT:-json}" in
  human|plain)
    rm -f "$LOG_PIPE"
    mkfifo -m 0600 "$LOG_PIPE"
    exec 3>&1 4>&2
    jq -Rr --unbuffered -f /usr/local/share/gobastion/log-human.jq < "$LOG_PIPE" >&3 &
    LOG_PID=$!
    exec > "$LOG_PIPE" 2>&1
    ;;
esac
# Resolve Docker/Kubernetes secret mounts as root before the session wrappers
# drop privileges. Never source this file as shell code.
if [ "${EGRESS_ENC_KEY_FILE+x}" = x ]; then
  [ "${EGRESS_ENC_KEY+x}" != x ] || { echo "conflicting encryption key sources" >&2; exit 2; }
  EGRESS_ENC_KEY=$(cat "$EGRESS_ENC_KEY_FILE")
  unset EGRESS_ENC_KEY_FILE
  export EGRESS_ENC_KEY
fi
if [ "${EGRESS_ENC_KEYS_FILE+x}" = x ]; then
  [ "${EGRESS_ENC_KEYS+x}" != x ] || { echo "conflicting encryption keyring sources" >&2; exit 2; }
  EGRESS_ENC_KEYS=$(cat "$EGRESS_ENC_KEYS_FILE")
  unset EGRESS_ENC_KEYS_FILE
  export EGRESS_ENC_KEYS
fi
# Bootstrap is line-oriented. Keep keyring bytes intact so the Go parser can
# reject duplicate members instead of a JSON normalizer silently dropping them.
if [ -z "${EGRESS_ENC_KEYS:-}" ]; then EGRESS_ENC_KEYS='{}'; fi
EGRESS_ENC_KEY_ID=${EGRESS_ENC_KEY_ID:-default}
export EGRESS_ENC_KEYS EGRESS_ENC_KEY_ID
bootstrap_cr=$(printf '\r')
for bootstrap_value in "${DB_DRIVER:-}" "${DB_DSN:-}" "${EGRESS_ENC_KEY:-}" "$EGRESS_ENC_KEY_ID" "$EGRESS_ENC_KEYS" "${INSTANCE_ID:-}" "${OBS_ENABLED:-false}" "${OTEL_SDK_DISABLED:-}" "${OTEL_TRACES_EXPORTER:-}" "${OTEL_EXPORTER_OTLP_ENDPOINT:-}" "${OTEL_EXPORTER_OTLP_TRACES_ENDPOINT:-}" "${OTEL_EXPORTER_OTLP_ALLOW_HTTP_LOOPBACK:-}" "${OTEL_SERVICE_NAME:-}"; do
  case "$bootstrap_value" in
    *'
'*|*"$bootstrap_cr"*) echo "bootstrap settings must be single-line values" >&2; exit 2 ;;
  esac
done
{
  [ -z "${DB_DRIVER:-}" ] || printf 'DB_DRIVER=%s\n' "$DB_DRIVER"
  [ -z "${DB_DSN:-}" ] || printf 'DB_DSN=%s\n' "$DB_DSN"
  [ -z "${EGRESS_ENC_KEY:-}" ] || printf 'EGRESS_ENC_KEY=%s\n' "$EGRESS_ENC_KEY"
  printf 'EGRESS_ENC_KEY_ID=%s\nEGRESS_ENC_KEYS=%s\nOBS_ENABLED=%s\n' "$EGRESS_ENC_KEY_ID" "$EGRESS_ENC_KEYS" "${OBS_ENABLED:-false}"
  [ -z "${INSTANCE_ID:-}" ] || printf 'INSTANCE_ID=%s\n' "$INSTANCE_ID"
  [ -z "${OTEL_SDK_DISABLED:-}" ] || printf 'OTEL_SDK_DISABLED=%s\n' "$OTEL_SDK_DISABLED"
  [ -z "${OTEL_TRACES_EXPORTER:-}" ] || printf 'OTEL_TRACES_EXPORTER=%s\n' "$OTEL_TRACES_EXPORTER"
  [ -z "${OTEL_EXPORTER_OTLP_ENDPOINT:-}" ] || printf 'OTEL_EXPORTER_OTLP_ENDPOINT=%s\n' "$OTEL_EXPORTER_OTLP_ENDPOINT"
  [ -z "${OTEL_EXPORTER_OTLP_TRACES_ENDPOINT:-}" ] || printf 'OTEL_EXPORTER_OTLP_TRACES_ENDPOINT=%s\n' "$OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"
  [ -z "${OTEL_EXPORTER_OTLP_ALLOW_HTTP_LOOPBACK:-}" ] || printf 'OTEL_EXPORTER_OTLP_ALLOW_HTTP_LOOPBACK=%s\n' "$OTEL_EXPORTER_OTLP_ALLOW_HTTP_LOOPBACK"
  [ -z "${OTEL_SERVICE_NAME:-}" ] || printf 'OTEL_SERVICE_NAME=%s\n' "$OTEL_SERVICE_NAME"
} > /run/gobastion/db.conf
# Only the small sudo session/sync wrappers read this file. The application
# itself runs as the connected user and receives these values via its private
# process environment.
chmod 600 /run/gobastion/db.conf

SYNC_INTERVAL="${SYNC_INTERVAL_SECONDS:-300}"
if ! printf '%s' "$SYNC_INTERVAL" | grep -Eq '^[1-9][0-9]*$'; then
	echo "SYNC_INTERVAL_SECONDS must be a positive integer" >&2
	exit 2
fi
SYNC_RETRY="${SYNC_RETRY_SECONDS:-10}"
if ! printf '%s' "$SYNC_RETRY" | grep -Eq '^[1-9][0-9]?$' || [ "$SYNC_RETRY" -gt 60 ]; then
	echo "SYNC_RETRY_SECONDS must be an integer between 1 and 60" >&2
	exit 2
fi
SYNC_HEALTH_FILE=/run/gobastion/sync.healthy
SYNC_LAST_SUCCESS_FILE=/run/gobastion/sync.last_success
rm -f "$SYNC_HEALTH_FILE"

periodic_sync() {
	sync_binary=$1
	sync_delay=$SYNC_INTERVAL
	while true; do
		sleep "$sync_delay" || return 1
		if "$sync_binary" --sync; then
			date +%s > "$SYNC_LAST_SUCCESS_FILE" || return 1
			: > "$SYNC_HEALTH_FILE" || return 1
			sync_delay=$SYNC_INTERVAL
		else
			sync_status=$?
			rm -f "$SYNC_HEALTH_FILE" || return 1
			sync_record=$(printf '{"version":"1.1","host":"%s","timestamp":%s,"level":3,"short_message":"periodic synchronization failed; retrying","_mode":"system","_event":"sync_failed","event_type":"sync_failed","_exit_code":%s,"_retry_seconds":%s}' \
				"${HOSTNAME:-goBastion}" "$(date +%s)" "$sync_status" "$SYNC_RETRY")
			printf '%s\n' "$sync_record" >&2
			if [ -n "${ALERT_SYNC_FEED:-}" ]; then
				# Replaced rather than appended: constant size, and the follower
				# reopens a new file.
				{ printf '%s\n' "$sync_record" > "$ALERT_SYNC_FEED.tmp" && mv "$ALERT_SYNC_FEED.tmp" "$ALERT_SYNC_FEED"; } || true
			fi
			sync_delay=$SYNC_RETRY
		fi
	done
}

# Reconcile permissions for persisted volumes and accounts created by older
# images. Database access is still a separate control-plane hardening gap.
# The recording account namespace is root-controlled; only the authoritative
# Go reconciliation assigns the dedicated recording-auditors group.
chown root:gobastion /var/lib/goBastion /app/ttyrec
chown root:root /goBastion.log
chmod 0600 /goBastion.log
chmod 2770 /var/lib/goBastion
chmod 0751 /app/ttyrec
find /var/lib/goBastion -type d -exec chmod 2770 {} \;
find /var/lib/goBastion -type d -exec chgrp gobastion {} \;
find /var/lib/goBastion -type f -exec chgrp gobastion {} \;
find /var/lib/goBastion -type f -exec chmod 0660 {} \;
# Never recursively widen permissions in user-controlled recording trees.
# Account/server permissions are validated through directory descriptors.
# Existing shared or foreign-owned trees require a stopped offline migration;
# startup must fail rather than silently adopting or recursively chowning them.
for home_dir in /home/*; do
	[ -d "$home_dir" ] || continue
	account=${home_dir##*/}
	if printf '%s' "$account" | grep -Eq '^[a-z0-9][a-z0-9._-]{0,31}$'; then
		addgroup "$account" gobastion >/dev/null 2>&1 || true
	fi
done

# ── Log tail ─────────────────────────────────────────────────────────────────
# Tail GELF app logs immediately so docker logs captures startup events
# (DB connect, migrations, no-admin warnings) before sshd even starts.
touch /goBastion.log
tail -f /goBastion.log &
TAIL_PID=$!

# Sessions send framed JSON to the root collector. The log itself is never
# writable by the bastion group. Wait for its socket before admitting users.
/app/audit-writer &
AUDIT_PID=$!
audit_wait=0
while [ ! -S /run/gobastion-audit/audit.sock ]; do
	if ! kill -0 "$AUDIT_PID" 2>/dev/null || [ "$audit_wait" -ge 50 ]; then
		echo '{"event_type":"audit_collector_startup_failed","decision":"error"}' >&2
		exit 1
	fi
	audit_wait=$((audit_wait + 1))
	sleep 0.1
done

# ── Alerts ───────────────────────────────────────────────────────────────────
# Optional and not required to serve SSH: a failure is reported, not fatal.
if [ -n "${DISCORD_WEBHOOK_URL:-}${DISCORD_WEBHOOK_URL_FILE:-}${ALERT_WEBHOOK_URL:-}${ALERT_WEBHOOK_URL_FILE:-}" ]; then
	ALERT_FEED=/run/gobastion/alert.sshd
	ALERT_SYNC_FEED=/run/gobastion/alert.sync
	: > "$ALERT_FEED"
	: > "$ALERT_SYNC_FEED"
	export ALERT_FEED ALERT_SYNC_FEED
	/app/notifier &
	NOTIFY_PID=$!
fi

# ── First install ────────────────────────────────────────────────────────────
# Auto startup: syncs DB state to OS if present.
# Exits 3 if no admin exists (no TTY) — waits until one is created via --firstInstall.
while true; do
	set +e
	/app/goBastion
	startup_status=$?
	set -e
	[ "$startup_status" -ne 0 ] || break
	if [ "$startup_status" -ne 3 ]; then
		printf '{"version":"1.1","host":"%s","timestamp":%s,"level":3,"short_message":"startup failed","_mode":"system","_event":"startup_failed","event_type":"startup_failed","_exit_code":%s}\n' \
		  "${HOSTNAME:-goBastion}" "$(date +%s)" "$startup_status"
		exit "$startup_status"
	fi
    printf '{"version":"1.1","host":"%s","timestamp":%s,"level":4,"short_message":"Waiting for first admin. Run: docker exec -it %s /app/goBastion --firstInstall","_mode":"system","_event":"first_install_required","event_type":"first_install_required"}\n' \
      "${HOSTNAME:-goBastion}" "$(date +%s)" "${HOSTNAME:-goBastion}"
    sleep 5
done
date +%s > "$SYNC_LAST_SUCCESS_FILE"
: > "$SYNC_HEALTH_FILE"

# SQLite may create its main file with 0644 independently of the umask. The
# root bootstrap has finished, so normalize it before accepting SSH sessions.
find /var/lib/goBastion -type f -exec chgrp gobastion {} \;
find /var/lib/goBastion -type f -exec chmod 0660 {} \;

# Dedicated read-only HTTP exporter; session processes only update DB counters.
# It binds loopback and reads its own root-only bearer-token file.
case "${OBS_ENABLED:-false}" in
  true|TRUE|True|1|t|T) /app/observability & OBS_PID=$! ;;
esac

# ── Periodic sync ────────────────────────────────────────────────────────────
# Enforce DB as source of truth at configurable intervals.
# Logs drift (rogue users, key changes) and corrects it automatically.
# Override with SYNC_INTERVAL_SECONDS env var (default: 300 = 5 minutes).
# A failed pass marks health degraded and retries; an unexpected worker exit
# is fatal to PID 1 so the container cannot serve indefinitely without sync.
periodic_sync /app/goBastion &
SYNC_PID=$!

# ── sshd ─────────────────────────────────────────────────────────────────────
printf '{"version":"1.1","host":"%s","timestamp":%s,"level":6,"short_message":"starting sshd","_mode":"system","_event":"sshd_start","event_type":"sshd_start"}\n' \
  "${HOSTNAME:-goBastion}" "$(date +%s)"

# -e sends sshd logs to stderr instead of syslog. A FIFO lets PID 1 track
# sshd and the formatter independently, preserving sshd's real exit status.
rm -f "$SSHD_LOG_PIPE"
mkfifo -m 0600 "$SSHD_LOG_PIPE"
awk -v FEED="$ALERT_FEED" '
function esc(s,    t){ t=s; gsub(/\\/,"\\\\",t); gsub(/"/,"\\\"",t); gsub(/\r/,"",t); gsub(/[\001-\037]/,"?",t); return t }

function emit(msg, host, lvl, ev, from, port, user, to, fp,    now, out, ts, Y,M,D,h,m,s,d,z,era,doe,yoe,doy,mp,t){
  now = systime()
  if (now == _last_ts) { _seq++ } else { _last_ts = now; _seq = 0 }
  # Format explicitly: awk would print a fractional epoch as 1.79674e+09.
  ts = sprintf("%.4f", now + _seq/10000)
  # Compute ISO 8601 time from unix timestamp (no strftime in busybox awk)
  s = now % 60; t = int(now / 60)
  m = t % 60;   t = int(t / 60)
  h = t % 24;   d = int(t / 24)
  z = d + 719468; era = int(z / 146097)
  doe = z - era * 146097
  yoe = int((doe - int(doe/1460) + int(doe/36524) - int(doe/146096)) / 365)
  Y = yoe + era * 400
  doy = doe - (365*yoe + int(yoe/4) - int(yoe/100))
  mp = int((5*doy + 2) / 153)
  D = doy - int((153*mp + 2) / 5) + 1
  M = (mp < 10) ? mp + 3 : mp - 9
  Y = (M <= 2) ? Y + 1 : Y
  out = "{"
  out = out "\"version\":\"1.1\""
  out = out ",\"host\":\"" esc(host) "\""
  out = out ",\"short_message\":\"" esc(msg) "\""
  out = out ",\"timestamp\":" ts
  out = out ",\"level\":" lvl
  out = out ",\"msg\":\"" esc(msg) "\""
  out = out sprintf(",\"time\":\"%04d-%02d-%02dT%02d:%02d:%02dZ\"", Y, M, D, h, m, s)
  out = out ",\"_mode\":\"ssh\""
  if (ev  != "") out = out ",\"_event\":\"" esc(ev) "\""
  # event_type matches application records, so one field filters every source.
  out = out ",\"event_type\":\"" (ev != "" ? "sshd_" ev : "sshd_message") "\""
  if (from!= "") out = out ",\"_from\":\"" esc(from) "\""
  if (to  != "") out = out ",\"_to\":\"" esc(to) "\""
  if (port!= "") out = out ",\"_port\":" port
  if (user!= "") out = out ",\"_user\":\"" esc(user) "\""
  if (fp  != "") out = out ",\"_fingerprint\":\"" esc(fp) "\""
  if (ambiguous) out = out ",\"_ambiguous_source\":true"
  out = out "}"
  print out
  fflush()
  # Alerts read authentication outcomes from a small root-only file, kept
  # bounded so that connection floods cannot fill the disk.
  if (FEED != "" && (ev == "auth_failed" || ev == "invalid_user" || ev == "auth_success")) {
    if (++fed > 1000) { close(FEED); fed = 1; print out > FEED }
    else print out >> FEED
    fflush(FEED)
  }
}

function extract_fp(s,    tmp){
  if (match(s, /SHA256:[A-Za-z0-9+\/=]+/)) {
    return substr(s, RSTART, RLENGTH)
  }
  return ""
}

function port_clean(p,    x){
  # "57852:11:" -> "57852"
  split(p, x, ":")
  return x[1]
}

BEGIN {
  host = (ENVIRON["HOSTNAME"] != "" ? ENVIRON["HOSTNAME"] : "goBastion")
}

# User names are free text chosen by the client and can imitate the address part
# of a line. Trust "<ip> port <n>" only when the line holds exactly one.
function peer(f, n,    i, found, at) {
  found = 0
  for (i = 2; i < n; i++) {
    if (f[i] == "port" && f[i+1] ~ /^[0-9]+(:|$)/ && f[i-1] ~ /^[0-9a-fA-F.:]+(%[A-Za-z0-9_.-]+)?$/) { found++; at = i }
  }
  if (found > 1) ambiguous = 1
  return found == 1 ? at : 0
}

function trim(s) { gsub(/^[ \t]+|[ \t]+$/, "", s); return s }

{
  raw = $0
  gsub(/\r$/, "", raw)

    # One input line is one record: splitting on message text would let a client
    # forge records through its user name.
    msg = trim(raw)
    if (msg == "") next

    # Routine VERBOSE chatter: each is followed by an auth_success or failure line.
    if (msg ~ /^(Accepted key |Postponed publickey for )/ || msg ~ /^User child is on pid [0-9]+$/) next

    # defaults
    lvl=6; ev=""
    from=""; port=""; user=""; to=""; fp=""; ambiguous=0

    # tokenize (space-separated, POSIX-compatible)
    n = split(msg, f, /[[:space:]]+/)

    # --- Listen ---
    if (msg ~ /^Server listening on /) {
      ev="listen"
    }

    # --- Connection ---
    # "Connection from <ip> port <p> on <to> port <p2> [rdomain ...]"
    # f[1]=Connection f[2]=from f[3]=IP f[4]=port f[5]=PORT f[6]=on f[7]=TO
    else if (msg ~ /^Connection from /) {
      if (n >= 7) {
        from = f[3]
        port = port_clean(f[5])
        to   = f[7]
        ev="connect"
      }
    }

    # --- Auth success ---
    # "Accepted publickey for <user> from <ip> port <p> ..."
    else if (msg ~ /^Accepted publickey for /) {
      if (n >= 8) {
        user=f[4]; from=f[6]; port=port_clean(f[8])
        ev="auth_success"
        fp=extract_fp(msg)
      }
    }

    # --- Session start ---
    else if (msg ~ /^Starting session:/) {
      for (i=1; i<=n; i++) {
        if (f[i] == "for"  && i+1 <= n) user = f[i+1]
        if (f[i] == "from" && i+1 <= n) from = f[i+1]
        if (f[i] == "port" && i+1 <= n) { port = port_clean(f[i+1]); break }
      }
      ev="session_start"
    }

    # --- Failures / abuse ---
    # "Failed publickey for root from 1.2.3.4 port 12345 ..."
    # "Failed publickey for invalid user bob from 1.2.3.4 port 12345 ..."
    else if (msg ~ /^Failed (password|publickey) for /) {
      if (f[4] == "invalid" && f[5] == "user") {
        user = f[6]
      } else {
        user = f[4]
      }
      at = peer(f, n)
      if (at) { from = f[at-1]; port = port_clean(f[at+1]) } else user = ""
      ev="auth_failed"
      lvl=4
      fp=extract_fp(msg)
    }
    # "Invalid user <user> from <ip> port <p>"
    else if (msg ~ /^Invalid user /) {
      user=f[3]
      at = peer(f, n)
      if (at) { from = f[at-1]; port = port_clean(f[at+1]) } else user = ""
      ev="invalid_user"
      lvl=4
    }
    # "Connection closed by invalid user <user> <ip> port <p> [preauth]"
    # f[1]=Connection f[2]=closed f[3]=by f[4]=invalid f[5]=user f[6]=USER f[7]=IP f[8]=port f[9]=PORT
    else if (msg ~ /^Connection closed by invalid user /) {
      user=f[6]
      at = peer(f, n)
      if (at) { from = f[at-1]; port = port_clean(f[at+1]) } else user = ""
      ev="closed"
      lvl=4
    }
    # "Connection closed by authenticating user <user> <ip> port <p> [preauth]"
    # f[1]=Connection f[2]=closed f[3]=by f[4]=authenticating f[5]=user f[6]=USER f[7]=IP f[8]=port f[9]=PORT
    else if (msg ~ /^Connection closed by authenticating user /) {
      user=f[6]
      at = peer(f, n)
      if (at) { from = f[at-1]; port = port_clean(f[at+1]) } else user = ""
      ev="closed"
      lvl=4
    }
    # "Connection closed by <ip> port <p> [preauth]"
    else if (msg ~ /^Connection closed by /) {
      for (i=1; i<=n; i++) {
        if (f[i] == "by"   && i+1 <= n) from = f[i+1]
        if (f[i] == "port" && i+1 <= n) { port = port_clean(f[i+1]); break }
      }
      ev="closed"
      lvl=4
    }
    # "Timeout before authentication for connection from <ip> to <ip>, pid = ..."
    else if (msg ~ /^Timeout before authentication for connection from /) {
      for (i=1; i<=n; i++) {
        if (f[i] == "from" && i+1 <= n) from = f[i+1]
        if (f[i] == "to"   && i+1 <= n) to   = f[i+1]
      }
      ev="timeout"
      lvl=4
    }
    # "srclimit_penalise: ipv4: new <ip>/<mask> deferred penalty ..."
    else if (msg ~ /^srclimit_penalise:/) {
      for (i=1; i<=n; i++) {
        if (f[i] == "new" && i+1 <= n) {
          split(f[i+1], z, "/")
          from = z[1]
          break
        }
      }
      ev="rate_limit"
      lvl=4
    }

    # --- Disconnects ---
    # "Received disconnect from <ip> port <p>:11: ..."
    # This is always paired with a "Disconnected from [user|invalid user] X" line — we
    # emit only this one to avoid duplicates. It carries IP+port; the username was already
    # logged in the auth_success / auth_failed event above.
    else if (msg ~ /^Received disconnect from /) {
      for (i=1; i<=n; i++) {
        if (f[i] == "from" && i+1 <= n) from = f[i+1]
        if (f[i] == "port" && i+1 <= n) { port = port_clean(f[i+1]); break }
      }
      ev="disconnect"
    }
    # "Disconnected from authenticating user <user> <ip> port <p> [preauth]"
    # Emitted when auth fails before a session is established (no Received disconnect pair).
    # f[1]=Disconnected f[2]=from f[3]=authenticating f[4]=user f[5]=USER f[6]=IP f[7]=port f[8]=PORT
    else if (msg ~ /^Disconnected from authenticating user /) {
      user=f[5]
      at = peer(f, n)
      if (at) { from = f[at-1]; port = port_clean(f[at+1]) } else user = ""
      ev="disconnect"
      lvl=4
    }
    # "Disconnected from user <user> <ip> port <p>" — always paired with Received disconnect; skip.
    # "Disconnected from invalid user <user> <ip> port <p>" — same; skip.
    else if (msg ~ /^Disconnected from (user |invalid user )/) {
      next
    }

    emit(msg, host, lvl, ev, from, port, user, to, fp)
}
' < "$SSHD_LOG_PIPE" &
AWK_PID=$!

/usr/sbin/sshd -D -e > "$SSHD_LOG_PIPE" 2>&1 &
SSHD_PID=$!
notify_restarts=0
while kill -0 "$SSHD_PID" 2>/dev/null; do
	if [ -n "$LOG_PID" ] && ! kill -0 "$LOG_PID" 2>/dev/null; then
		exec 1>&3 2>&4
		LOG_PID=""
		echo '{"event_type":"log_formatter_failed","decision":"error"}' >&2
		cleanup 1
	fi
	if ! kill -0 "$AUDIT_PID" 2>/dev/null; then
		echo '{"event_type":"audit_collector_failed","decision":"error"}' >&2
		cleanup 1
	fi
	if ! kill -0 "$SYNC_PID" 2>/dev/null; then
		echo '{"event_type":"periodic_sync_worker_failed","decision":"error"}' >&2
		cleanup 1
	fi
	# Alerting is optional: restart it a few times, never stop serving SSH.
	if [ -n "$NOTIFY_PID" ] && ! kill -0 "$NOTIFY_PID" 2>/dev/null; then
		wait "$NOTIFY_PID" 2>/dev/null || true
		NOTIFY_PID=""
		if [ "$notify_restarts" -lt 5 ]; then
			notify_restarts=$((notify_restarts + 1))
			/app/notifier &
			NOTIFY_PID=$!
		else
			echo '{"event_type":"alerting_stopped","decision":"error"}' >&2
		fi
	fi
  if [ -n "$OBS_PID" ] && ! kill -0 "$OBS_PID" 2>/dev/null; then
    echo '{"event_type":"observability_daemon_failed","decision":"error"}' >&2
    cleanup 1
  fi
  sleep 1
done
set +e
wait "$SSHD_PID"
sshd_status=$?
set -e
SSHD_PID=""
wait "$AWK_PID" 2>/dev/null || true
AWK_PID=""
cleanup "$sshd_status"
