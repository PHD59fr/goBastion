package session

import (
	"context"
	"testing"
	"time"

	"goBastion/internal/models"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

func TestSessionHeartbeatRefreshesRegistration(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:heartbeat?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&models.ActiveSession{}); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	row := models.ActiveSession{SessionID: "beat", InstanceID: "i", Username: "u", Kind: "ssh", UpdatedAt: old}
	if err := db.Create(&row).Error; err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	startSessionHeartbeat(ctx, db, "beat", 10*time.Millisecond)
	for deadline := time.Now().Add(5 * time.Second); ; {
		var got models.ActiveSession
		if err := db.First(&got, "session_id = ?", "beat").Error; err == nil && got.UpdatedAt.After(old.Add(time.Minute)) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("registration was not refreshed")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
