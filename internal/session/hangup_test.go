package session

import (
	"testing"
	"time"
)

func TestHangupEndsIdleShellAtOnce(t *testing.T) {
	ended := 0
	watcher := newHangupWatcher(func() { ended++ }, time.Hour)
	watcher.hangup(nil)
	if ended != 1 {
		t.Fatalf("ended %d times, want 1", ended)
	}
}

func TestHangupWaitsForRunningCommand(t *testing.T) {
	ended := make(chan struct{})
	watcher := newHangupWatcher(func() { close(ended) }, time.Hour)
	done := make(chan struct{})
	defer close(done)
	watcher.command(func() {
		go watcher.hangup(done)
		for !watcher.hungUp.Load() {
			time.Sleep(time.Millisecond)
		}
		select {
		case <-ended:
			t.Error("shell ended while its command was running")
		default:
		}
	})
	select {
	case <-ended:
	default:
		t.Fatal("shell survived the command that outlived its client")
	}
}

func TestHangupBoundsStuckCommand(t *testing.T) {
	ended := make(chan struct{})
	watcher := newHangupWatcher(func() { close(ended) }, 10*time.Millisecond)
	watcher.running.Store(true)
	go watcher.hangup(nil)
	select {
	case <-ended:
	case <-time.After(2 * time.Second):
		t.Fatal("stuck command kept the shell alive")
	}
}
