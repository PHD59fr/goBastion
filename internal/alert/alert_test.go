package alert

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRules(t *testing.T) {
	rules, err := ParseRules("")
	if err != nil {
		t.Fatal(err)
	}
	engine := NewEngine(rules)
	now := time.Now()
	root := []byte(`{"event_type":"ssh_connect","_user":"phd","_target_user":"root","_target_host":"10.0.0.1","_key_id":"k"}`)
	if a, ok := engine.Evaluate(root, now); !ok || a.Rule != RootLogin {
		t.Fatalf("root login: %v %v", a, ok)
	}
	if _, ok := engine.Evaluate(root, now.Add(time.Second)); ok {
		t.Fatal("repetition not suppressed")
	}
	for _, quiet := range []string{
		`{"event_type":"ssh_connect","_target_user":"root","_target_host":"10.0.0.2"}`,
		`{"event_type":"ssh_connect","_target_user":"deploy","_key_id":"k"}`,
		`{"event_type":"login"}`, `not json`,
	} {
		if a, ok := engine.Evaluate([]byte(quiet), now); ok {
			t.Fatalf("unexpected alert for %s: %v", quiet, a)
		}
	}
	event := func(name string, port int) []byte {
		return []byte(fmt.Sprintf(`{"event_type":%q,"_from":"192.0.2.9","_user":"x","_port":%d}`, name, port))
	}
	// Rejected keys before an accepted one are not an attack.
	for port := 1; port <= 3*failureThreshold; port++ {
		for range 3 {
			if _, ok := engine.Evaluate(event("sshd_auth_failed", port), now); ok {
				t.Fatal("successful logins raised an alert")
			}
		}
		engine.Evaluate(event("sshd_auth_success", port), now)
	}
	for i := 1; i <= failureThreshold; i++ {
		_, first := engine.Evaluate(event("sshd_invalid_user", 1000+i), now)
		_, second := engine.Evaluate(event("sshd_auth_failed", 1000+i), now)
		if first != (i == failureThreshold) || second {
			t.Fatalf("connection %d alerted=%v,%v", i, first, second)
		}
	}
	if _, ok := engine.Evaluate([]byte(`{"event_type":"sftp_session","_to":"group","_effective_user":"root","_target_host":"sftp-host"}`), now); !ok {
		t.Fatal("root SFTP session not reported")
	}
	for _, line := range []string{
		`{"event_type":"host_key_changed","_target_host":"h"}`,
		`{"event_type":"sync_failed"}`,
		`{"event_type":"session_kill_requested","_actor":"a","_target_user":"b","_target_session_id":"s"}`,
	} {
		if _, ok := engine.Evaluate([]byte(line), now); !ok {
			t.Fatalf("no alert for %s", line)
		}
	}
	only, err := ParseRules("sync_failed")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := NewEngine(only).Evaluate(root, now); ok {
		t.Fatal("disabled rule alerted")
	}
	if _, err := ParseRules("nope"); err == nil {
		t.Fatal("unknown rule accepted")
	}
}

func TestSendNeutralizesMentionsAndHidesURL(t *testing.T) {
	var body string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		body = string(data)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	d, err := NewDestination("DISCORD_WEBHOOK_URL", server.URL+"/secret-token", true)
	if err != nil {
		t.Fatal(err)
	}
	sender := NewSender("node`1")
	sender.Client = server.Client()
	if err := sender.Send(context.Background(), d, Alert{Rule: "test", Message: clean("@everyone ` x\ny")}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body, `"allowed_mentions":{"parse":[]}`) || strings.Count(body, "`") != 2 {
		t.Fatalf("unsafe Discord payload: %s", body)
	}
	server.Close()
	if err := sender.Send(context.Background(), d, Alert{}); err == nil || strings.Contains(err.Error(), "secret-token") {
		t.Fatalf("error must exist without the URL: %v", err)
	}
	if _, err := NewDestination("X", "http://example.com/secret-token", false); err == nil || strings.Contains(err.Error(), "secret-token") {
		t.Fatalf("plain HTTP accepted or URL leaked: %v", err)
	}
}

func TestFollowReadsOnlyNewLinesAcrossTruncation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	if err := os.WriteFile(path, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	appendText := func(text string) {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = f.Close() }()
		_, _ = f.WriteString(text)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ready, lines := make(chan struct{}), make(chan string, 8)
	done := make(chan error, 1)
	go func() {
		done <- Follow(ctx, path, 5*time.Millisecond, func() { close(ready) }, func(l []byte) { lines <- string(l) })
	}()
	<-ready
	expect := func(want string) {
		t.Helper()
		select {
		case got := <-lines:
			if got != want {
				t.Fatalf("got %q, want %q", got, want)
			}
		case <-ctx.Done():
			t.Fatalf("missing line %q", want)
		}
	}
	appendText("par")
	time.Sleep(30 * time.Millisecond)
	appendText("tial\n")
	expect("partial\n")
	appendText(strings.Repeat("x", maxLineBytes+10) + "\nafter\n")
	expect("after\n")
	if err := os.Truncate(path, 0); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	appendText("new\n")
	expect("new\n")
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
