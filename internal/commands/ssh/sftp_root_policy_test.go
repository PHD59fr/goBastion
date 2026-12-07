package ssh

import (
	"io"
	"log/slog"
	"strings"
	"testing"

	"goBastion/internal/config"
	"goBastion/internal/models"
)

func TestSFTPSessionDeniesRootResolvedFromWildcard(t *testing.T) {
	config.ResetForTesting()
	_ = config.Load()
	t.Cleanup(config.ResetForTesting)
	cfg := config.DefaultConfig()
	cfg.DenyRootTarget.Enabled = true
	config.SetForTesting(cfg)
	db := newTestDB(t)
	user := models.User{Username: "alice", Role: models.RoleUser, Enabled: true}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&models.SelfAccess{UserID: user.ID, Username: "*", Server: "target.invalid", Port: 22, Protocol: "ssh"}).Error; err != nil {
		t.Fatal(err)
	}
	err := SFTPSession(db, user, *slog.New(slog.NewTextHandler(io.Discard, nil)), "target.invalid:22")
	if err == nil || !strings.Contains(err.Error(), "'root' target") {
		t.Fatalf("root policy was not applied to the effective account: %v", err)
	}
}
