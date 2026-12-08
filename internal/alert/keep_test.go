package alert

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestKeepRecoversFromAnUnavailableFeed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "feed")
	ctx, cancel := context.WithCancel(context.Background())
	failed := make(chan error, 8)
	lines := make(chan string, 64)
	done := make(chan struct{})
	go func() {
		defer close(done)
		Keep(ctx, path, 5*time.Millisecond, func(err error) { failed <- err }, func(line []byte) { lines <- string(line) })
	}()
	defer func() { cancel(); <-done }()
	if err := <-failed; err == nil {
		t.Fatal("missing feed not reported")
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	deadline := time.After(5 * time.Second)
	for {
		if _, err := file.WriteString("event\n"); err != nil {
			t.Fatal(err)
		}
		select {
		case <-lines:
			return
		case <-deadline:
			t.Fatal("the feed was never read")
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func TestFollowRefusesSymbolicLinks(t *testing.T) {
	dir := t.TempDir()
	target, link := filepath.Join(dir, "target"), filepath.Join(dir, "link")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{link, dir} {
		if err := Follow(context.Background(), path, time.Millisecond, nil, func([]byte) {}); err == nil {
			t.Errorf("followed %s", path)
		}
	}
}
