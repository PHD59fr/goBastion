package recording

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPruneRemovesOnlyExpiredPublishedRecordings(t *testing.T) {
	root := t.TempDir()
	// Archive ancestors must not be group-writable, whatever the umask.
	for _, dir := range []string{filepath.Dir(root), root} {
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	archive := filepath.Join(root, "archive")
	outside := t.TempDir()
	now := time.Now()
	old := now.Add(-40 * 24 * time.Hour)
	write := func(path string, modified time.Time) string {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, modified, modified); err != nil {
			t.Fatal(err)
		}
		return path
	}
	server := filepath.Join(archive, "alice", "host1")
	expired := write(filepath.Join(server, "a.ttyrec.gz"), old)
	sidecar := write(filepath.Join(server, "a.ttyrec.gz.integrity.json"), old)
	encrypted := write(filepath.Join(server, "db.gobrec"), old)
	recent := write(filepath.Join(server, "b.ttyrec.gz"), now)
	unrelated := write(filepath.Join(server, "notes.txt"), old)
	spool := write(filepath.Join(archive, "alice", "host1", ".ssh-record-1", "live.ttyrec"), old)
	pending := write(filepath.Join(archive, ".db-pending", "db-record-1", "live.ttyrec"), old)
	target := write(filepath.Join(outside, "keep.ttyrec.gz"), old)
	linkedDirTarget := write(filepath.Join(outside, "dir", "keep.ttyrec.gz"), old)
	if err := os.Symlink(target, filepath.Join(server, "link.ttyrec.gz")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Dir(linkedDirTarget), filepath.Join(archive, "alice", "linked")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(archive, 0o700); err != nil {
		t.Fatal(err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if removed, err := Prune(archive, 0, now, log); err != nil || removed != 0 {
		t.Fatalf("disabled retention removed %d: %v", removed, err)
	}
	removed, err := Prune(archive, 30*24*time.Hour, now, log)
	if err != nil || removed != 2 {
		t.Fatalf("removed %d, err %v", removed, err)
	}
	for _, path := range []string{expired, sidecar, encrypted} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("expired file kept: %s", path)
		}
	}
	for _, path := range []string{recent, unrelated, spool, pending, target, linkedDirTarget} {
		if _, err := os.Lstat(path); err != nil {
			t.Errorf("file removed: %s", path)
		}
	}
}
