package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSecretFileIsBoundedAndRegular(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(write("url", "https://example.invalid/hook\n"), link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ALERT_WEBHOOK_URL", "")
	t.Setenv("ALERT_WEBHOOK_URL_FILE", link)
	if got, err := secret("ALERT_WEBHOOK_URL"); err != nil || got != "https://example.invalid/hook" {
		t.Fatalf("mounted secret: %q %v", got, err)
	}
	for _, path := range []string{dir, write("big", strings.Repeat("a", maxSecretBytes+1))} {
		t.Setenv("ALERT_WEBHOOK_URL_FILE", path)
		if _, err := secret("ALERT_WEBHOOK_URL"); err == nil {
			t.Errorf("accepted %s", path)
		}
	}
}
