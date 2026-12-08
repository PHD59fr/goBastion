package session

import (
	"context"
	"errors"
	"testing"

	"goBastion/internal/models"
)

func TestCheckKillRequest(t *testing.T) {
	db, _, actor := actorMonitorFixture(t)
	if err := db.AutoMigrate(&models.ActiveSession{}); err != nil {
		t.Fatal(err)
	}
	record := models.ActiveSession{SessionID: "kill-me", InstanceID: "i", Username: actor.Username, Kind: "ssh"}
	if err := db.Create(&record).Error; err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, id := range []string{"", "kill-me", "unknown"} {
		if err := checkKillRequest(ctx, db, id); err != nil {
			t.Fatalf("%q stopped without a request: %v", id, err)
		}
	}
	if err := db.Model(&record).Update("kill_requested_by", "admin").Error; err != nil {
		t.Fatal(err)
	}
	if err := checkKillRequest(ctx, db, "kill-me"); !errors.Is(err, errSessionKillRequested) {
		t.Fatalf("request ignored: %v", err)
	}
	if err := db.Migrator().DropTable(&models.ActiveSession{}); err != nil {
		t.Fatal(err)
	}
	if err := checkKillRequest(ctx, db, "kill-me"); err == nil {
		t.Fatal("unreadable registry did not fail closed")
	}
}
