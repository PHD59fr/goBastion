// Package alert turns bastion log records into operator notifications.
package alert

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Rule names accepted in ALERT_EVENTS.
const (
	RootLogin      = "root_login"
	AuthFailures   = "auth_failures"
	HostKeyChanged = "host_key_changed"
	SyncFailed     = "sync_failed"
	SessionKill    = "session_kill"
)

var allRules = []string{RootLogin, AuthFailures, HostKeyChanged, SyncFailed, SessionKill}

const (
	failureThreshold = 10
	failureWindow    = 10 * time.Minute
	rootRepeatDelay  = time.Minute
	syncRepeatDelay  = 30 * time.Minute
	maxTrackedKeys   = 4096
)

// Alert is one notification.
type Alert struct {
	Rule    string
	Message string
}

// attempt is one failed authentication; connection is empty when unknown.
type attempt struct {
	at         time.Time
	connection string
}

// Engine applies the enabled rules and suppresses repetitions.
type Engine struct {
	enabled  map[string]bool
	failures map[string][]attempt
	quiet    map[string]time.Time
}

// ParseRules reads a comma-separated rule list; empty selects every rule.
func ParseRules(list string) (map[string]bool, error) {
	enabled := map[string]bool{}
	if strings.TrimSpace(list) == "" {
		for _, rule := range allRules {
			enabled[rule] = true
		}
		return enabled, nil
	}
	known := map[string]bool{}
	for _, rule := range allRules {
		known[rule] = true
	}
	for _, rule := range strings.Split(list, ",") {
		rule = strings.TrimSpace(rule)
		if rule == "" {
			continue
		}
		if !known[rule] {
			return nil, fmt.Errorf("unknown alert rule; valid rules are %s", strings.Join(allRules, ", "))
		}
		enabled[rule] = true
	}
	return enabled, nil
}

// NewEngine returns an engine for the given rules.
func NewEngine(enabled map[string]bool) *Engine {
	return &Engine{enabled: enabled, failures: map[string][]attempt{}, quiet: map[string]time.Time{}}
}

type record map[string]any

func (r record) text(keys ...string) string {
	for _, key := range keys {
		switch v := r[key].(type) {
		case string:
			if v != "" {
				return clean(v)
			}
		case float64:
			return fmt.Sprintf("%.0f", v)
		}
	}
	return ""
}

// clean bounds remote input and removes characters that could break out of the
// message layout.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) || r == '`' || r == 0x2028 || r == 0x2029 {
			return '?'
		}
		return r
	}, s)
	if runes := []rune(s); len(runes) > 120 {
		s = string(runes[:120]) + "…"
	}
	return s
}

// Evaluate returns the alert raised by one log line, if any.
func (e *Engine) Evaluate(line []byte, now time.Time) (Alert, bool) {
	var r record
	if json.Unmarshal(line, &r) != nil {
		return Alert{}, false
	}
	event := r.text("event_type", "msg")
	user := r.text("_user", "actor", "_actor")
	from := r.text("_from", "source_ip")
	target := r.text("_target_host", "target_host")

	switch event {
	case "ssh_connect":
		// Only the record that selected a key is an actual connection.
		if r.text("_target_user") != "root" || r.text("_key_id") == "" {
			return Alert{}, false
		}
		return e.once(RootLogin, user+"\x00"+target, rootRepeatDelay, now,
			fmt.Sprintf("root connection: %s → root@%s (from %s)", user, target, from))
	case "sshd_auth_failed", "sshd_invalid_user", "mfa_failure", "login_rejected":
		return e.failure(from, user, connection(from, r.text("_port")), now)
	case "sshd_auth_success":
		// sshd also logs every key the client offered before the accepted one.
		e.forget(from, connection(from, r.text("_port")))
	case "sftp_session":
		// Only the record that selected an access carries "to".
		if r.text("_to") == "" || r.text("_effective_user") != "root" {
			return Alert{}, false
		}
		return e.once(RootLogin, user+"\x00"+target, rootRepeatDelay, now,
			fmt.Sprintf("root SFTP session: %s → root@%s (from %s)", user, target, from))
	case "host_key_changed":
		return e.once(HostKeyChanged, target, rootRepeatDelay, now,
			fmt.Sprintf("host key changed for %s:%s (connection by %s refused)", target, r.text("_target_port"), user))
	case "sync_failed", "Failed to initialize database":
		return e.once(SyncFailed, "", syncRepeatDelay, now,
			"database synchronization failed; access changes may not be applied")
	case "session_kill_requested":
		return e.once(SessionKill, r.text("_target_session_id"), time.Minute, now,
			fmt.Sprintf("%s asked to stop a session of %s", r.text("_actor", "actor"), r.text("_target_user")))
	}
	return Alert{}, false
}

func (e *Engine) once(rule, key string, delay time.Duration, now time.Time, message string) (Alert, bool) {
	if !e.enabled[rule] {
		return Alert{}, false
	}
	key = rule + "\x00" + key
	if until, ok := e.quiet[key]; ok && now.Before(until) {
		return Alert{}, false
	}
	if len(e.quiet) >= maxTrackedKeys {
		clear(e.quiet)
	}
	e.quiet[key] = now.Add(delay)
	return Alert{Rule: rule, Message: message}, true
}

func connection(from, port string) string {
	if from == "" || port == "" {
		return ""
	}
	return from + " " + port
}

// forget drops the failures of a connection that finally authenticated.
func (e *Engine) forget(from, conn string) {
	if conn == "" {
		return
	}
	kept := e.failures[from][:0]
	for _, a := range e.failures[from] {
		if a.connection != conn {
			kept = append(kept, a)
		}
	}
	if len(kept) == 0 {
		delete(e.failures, from)
		return
	}
	e.failures[from] = kept
}

// failure alerts once a source reaches the threshold inside the window. Several
// failures on one connection count once.
func (e *Engine) failure(from, user, conn string, now time.Time) (Alert, bool) {
	if !e.enabled[AuthFailures] {
		return Alert{}, false
	}
	source := from
	if source == "" && user != "" {
		source = "user " + user
	}
	if source == "" {
		source = "an unidentified source"
	}
	if len(e.failures) >= maxTrackedKeys {
		clear(e.failures)
	}
	recent := e.failures[source][:0]
	counted := false
	for _, a := range e.failures[source] {
		if now.Sub(a.at) < failureWindow {
			recent = append(recent, a)
			counted = counted || (conn != "" && a.connection == conn)
		}
	}
	if !counted {
		recent = append(recent, attempt{at: now, connection: conn})
	}
	if len(recent) < failureThreshold {
		e.failures[source] = recent
		return Alert{}, false
	}
	delete(e.failures, source)
	return e.once(AuthFailures, source, failureWindow, now,
		fmt.Sprintf("%d failed authentication attempts in %s from %s (last user: %s)", failureThreshold, failureWindow, source, user))
}
