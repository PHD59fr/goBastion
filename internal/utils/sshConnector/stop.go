package sshConnector

import (
	"sync"
	"sync/atomic"
)

var (
	activeConnections atomic.Int32
	stopOnce          sync.Once
	stopRequested     = make(chan struct{})
)

// RequestStop asks every SSH connection of this process to stop through its
// normal teardown (temporary key removal, recording finalization). It reports
// false when no connection is running, in which case the caller may exit
// immediately: nothing needs cleaning up.
func RequestStop() bool {
	if activeConnections.Load() == 0 {
		return false
	}
	stopOnce.Do(func() { close(stopRequested) })
	return true
}
