# Render goBastion's structured log lines for `docker logs` (LOG_FORMAT=human).
# Run with: jq -Rr --unbuffered -f log-human.jq
# /goBastion.log stays JSON; this only changes the container output.

# Field values can contain remote input: never emit control characters, which
# could forge lines or drive the operator's terminal.
def clean: tostring | gsub("[\u0000-\u001f\u007f-\u009f  ]"; "?");
def value: clean | if . == "" or test("[ =\"]") then tojson else . end;

def render:
  . as $e
  | (($e.time // ($e.timestamp // now | floor | todate)) | clean | .[0:19] | sub("T"; " ")) as $time
  | (($e.level // (if $e.decision == "error" then 3 else 6 end))
     | if . <= 3 then "ERROR" elif . == 4 then "WARN " else "INFO " end) as $level
  # In application records "_event" is a detail (mfa_totp), not the event name.
  | ((if $e._mode != null then $e._event // $e.event_type else $e.event_type end
      // $e.msg // $e.short_message // "log") | clean) as $name
  # sshd and entrypoint lines without a precise event keep their sentence.
  | (if ($e._mode != null and ($e._event == null or $e._mode == "system" or ($e.level // 6) <= 4))
     then " " + (($e.short_message // $e.msg // "") | clean) else "" end) as $text
  | (if $e._mode == null then $name
     else ($e._event // "sshd" | clean) end) as $label
  | (if $e._mode == null and $e._event != null then ["method=" + ($e._event | value)] else [] end) as $method
  | [ $method[],
      ($e._user // $e.actor // $e._actor | select(. != null) | "user=" + value),
      ($e._from // $e.source_ip | select(. != null) | "from=" + value),
      (if ($e._target_host // "") != "" then
         "target=" + (((if ($e._target_user // "") != "" then $e._target_user + "@" else "" end)
           + $e._target_host + ":" + (($e._target_port // "22") | tostring)) | value)
       else empty end),
      # Everything else that is not an identifier or a duplicate.
      ($e | to_entries[]
       | select(.key | startswith("_"))
       | select(.key | test("^_(collector_|requested_target_|target_)") | not)
       | select(.key | IN("_event", "_event_id", "_session_id", "_mode", "_user", "_actor", "_from",
                          "_decision", "_duration", "_took", "_total", "_protocol", "_port",
                          "_instance_id") | not)
       | select(.value != null and .value != "")
       | (.key[1:] | clean) + "=" + (.value | if type == "string" then value else tojson | clean end)),
      (if $e.decision != null and $e.decision != "observe" then "decision=" + ($e.decision | value) else empty end),
      ($e.duration_ms | select(. != null) | "ms=" + (round | tostring)),
      ($e.session_id | select(. != null) | "session=" + (clean | .[0:8]))
    ] as $fields
  | $time + " " + $level + " " + ($label + "                      " | .[0:([22, ($label | length)] | max)])
    + $text + (if ($fields | length) > 0 then " " + ($fields | join(" ")) else "" end);

. as $raw
| try (fromjson | if type == "object" then render else error("not a record") end)
  catch ($raw | clean)
