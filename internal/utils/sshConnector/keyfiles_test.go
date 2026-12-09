package sshConnector

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSweepStaleKeyFiles(t *testing.T) {
	dir := t.TempDir()
	old := time.Now().Add(-time.Hour)
	write := func(name string, age time.Time) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("k"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, age, age); err != nil {
			t.Fatal(err)
		}
		return p
	}
	stale := write("sshkey-0b9f7c1e-2a34-4c56-8d78-90abcdef1234.pem", old)
	fresh := write("sshkey-1b9f7c1e-2a34-4c56-8d78-90abcdef1234.pem", time.Now())
	other := write("sshkey-not-a-uuid.pem", old)
	unrelated := write("notes.txt", old)
	outside := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(outside, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "sshkey-2b9f7c1e-2a34-4c56-8d78-90abcdef1234.pem")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if n := sweepStaleKeyFiles(dir, time.Now().Add(-staleKeyFileAge)); n != 1 {
		t.Fatalf("removed %d files", n)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatal("stale key file kept")
	}
	for _, p := range []string{fresh, other, unrelated, outside} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("%s removed: %v", p, err)
		}
	}
	if _, err := os.Lstat(link); err != nil {
		t.Fatal("symlink removed")
	}

	// A symlinked directory is not followed.
	linkedDir := filepath.Join(t.TempDir(), "tmp")
	if err := os.Symlink(dir, linkedDir); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(fresh, old, old)
	if n := sweepStaleKeyFiles(linkedDir, time.Now()); n != 0 {
		t.Fatalf("followed a symlinked directory: removed %d", n)
	}
	if n := sweepStaleKeyFiles(filepath.Join(dir, "missing"), time.Now()); n != 0 {
		t.Fatal("missing directory")
	}
}
