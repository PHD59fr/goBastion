package db

import (
	"encoding/base64"
	"strings"
	"testing"

	"goBastion/internal/config"
)

func TestExportStretchesPassphrasesOfAESKeyLength(t *testing.T) {
	for _, secret := range []string{"sixteen-chars-ok", "correcthorsebatterystaplepasswrd", "0123456789abcdef0123456789abcdef"} {
		key, kdf, err := deriveKeyForExport(secret)
		if err != nil || kdf.Name != "argon2id" {
			t.Fatalf("%q: kdf=%q err=%v", secret, kdf.Name, err)
		}
		restored, err := deriveKeyForImport(secret, kdf)
		if err != nil || string(restored) != string(key) {
			t.Fatalf("%q: derived key cannot be restored: %v", secret, err)
		}
		// Backups written with the previous direct mode must stay readable.
		if _, err := deriveKeyForImport(secret, exportKDFEnvelope{Name: "direct"}); err != nil {
			t.Fatalf("%q: legacy direct export rejected: %v", secret, err)
		}
	}
	generated := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	if _, kdf, err := deriveKeyForExport(generated); err != nil || kdf.Name != "direct" {
		t.Fatalf("generated key: kdf=%q err=%v", kdf.Name, err)
	}
}

func TestExportRefusesParametersImportWouldReject(t *testing.T) {
	config.ResetForTesting()
	_ = config.Load()
	t.Cleanup(config.ResetForTesting)
	cfg := config.DefaultConfig()
	cfg.DBExport.Argon2Memory = maxArgon2Memory + 1
	config.SetForTesting(cfg)
	if _, _, err := deriveKeyForExport("a passphrase"); err == nil {
		t.Fatal("export accepted parameters that import rejects")
	}
}

func TestImportReportsOversizedInput(t *testing.T) {
	config.ResetForTesting()
	_ = config.Load()
	t.Cleanup(config.ResetForTesting)
	cfg := config.DefaultConfig()
	cfg.DBExport.ImportMaxSize = 8
	config.SetForTesting(cfg)
	err := Import(nil, strings.NewReader("123456789"), nil)
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("err=%v", err)
	}
}
