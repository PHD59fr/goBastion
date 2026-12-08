package startup

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPruneRunsOncePerInterval(t *testing.T) {
	previous := pruneMarker
	t.Cleanup(func() { pruneMarker = previous })
	pruneMarker = filepath.Join(t.TempDir(), "marker")
	now := time.Now()
	if !pruneDue(now) {
		t.Fatal("first run is not due")
	}
	if err := os.WriteFile(pruneMarker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if pruneDue(now.Add(time.Hour)) || !pruneDue(now.Add(pruneInterval+time.Minute)) {
		t.Fatal("interval not respected")
	}
}
