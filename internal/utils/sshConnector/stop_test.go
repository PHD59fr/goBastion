package sshConnector

import "testing"

func TestRequestStopWithoutConnectionDoesNothing(t *testing.T) {
	if RequestStop() {
		t.Fatal("RequestStop reported a running connection when there is none")
	}
}

func TestRequestStopSignalsRunningConnection(t *testing.T) {
	activeConnections.Add(1)
	defer activeConnections.Add(-1)
	if !RequestStop() {
		t.Fatal("RequestStop did not see the running connection")
	}
	select {
	case <-stopRequested:
	default:
		t.Fatal("stop channel not closed")
	}
}
