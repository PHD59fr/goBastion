package session

import (
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// hangupCommandGrace lets a running command, such as an outgoing SSH session,
// finish its recording after the client disconnected.
const hangupCommandGrace = time.Minute

// hangupWatcher ends the interactive shell when its terminal disappears.
type hangupWatcher struct {
	running atomic.Bool
	hungUp  atomic.Bool
	end     func()
	grace   time.Duration
}

func newHangupWatcher(end func(), grace time.Duration) *hangupWatcher {
	return &hangupWatcher{end: sync.OnceFunc(end), grace: grace}
}

func (w *hangupWatcher) watch() (stop func()) {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGHUP)
	done := make(chan struct{})
	go func() {
		select {
		case <-signals:
			w.hangup(done)
		case <-done:
		}
	}()
	return func() {
		signal.Stop(signals)
		close(done)
	}
}

func (w *hangupWatcher) hangup(done <-chan struct{}) {
	w.hungUp.Store(true)
	if w.running.Load() {
		select {
		case <-time.After(w.grace):
		case <-done:
			return
		}
	}
	w.end()
}

// command runs one shell command and ends the shell afterwards if the client
// disconnected meanwhile.
func (w *hangupWatcher) command(run func()) {
	w.running.Store(true)
	defer func() {
		w.running.Store(false)
		if w.hungUp.Load() {
			w.end()
		}
	}()
	run()
}
