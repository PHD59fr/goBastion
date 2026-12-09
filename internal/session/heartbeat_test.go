package session

import (
	"context"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"goBastion/internal/config"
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

func TestSessionActivityFollowsTerminalInput(t *testing.T) {
	_ = config.Load()
	t.Cleanup(config.ResetForTesting)
	cfg := config.DefaultConfig()
	cfg.Session.MaxConcurrentSessions = 10
	config.SetForTesting(cfg)
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "activity.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&models.ActiveSession{}); err != nil {
		t.Fatal(err)
	}
	input := time.Now().Add(-42 * time.Second).Truncate(time.Second)
	var hasTerminal atomic.Bool
	previous := terminalInputTime
	terminalInputTime = func() (time.Time, bool) { return input, hasTerminal.Load() }
	t.Cleanup(func() { terminalInputTime = previous })

	user := createAdmissionActor(t, db)
	release, err := registerActiveSession(db, user, "no-tty", "tcp_proxy")
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	var got models.ActiveSession
	if err := db.First(&got, "session_id = ?", "no-tty").Error; err != nil {
		t.Fatal(err)
	}
	if got.LastActivityAt != nil {
		t.Fatalf("session without a terminal has activity %v", got.LastActivityAt)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	startSessionHeartbeat(ctx, db, "no-tty", 10*time.Millisecond)
	time.Sleep(50 * time.Millisecond)
	if err := db.First(&got, "session_id = ?", "no-tty").Error; err != nil || got.LastActivityAt != nil {
		t.Fatalf("heartbeat recorded activity without a terminal: %v %v", got.LastActivityAt, err)
	}

	hasTerminal.Store(true)
	for deadline := time.Now().Add(5 * time.Second); ; {
		if err := db.First(&got, "session_id = ?", "no-tty").Error; err == nil && got.LastActivityAt != nil {
			if !got.LastActivityAt.Equal(input) {
				t.Fatalf("activity = %v, want %v", got.LastActivityAt, input)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("heartbeat did not record terminal input")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Stop the heartbeat first: SQLite would refuse the concurrent write.
	cancel()
	time.Sleep(20 * time.Millisecond)
	release2, err := registerActiveSession(db, user, "tty", "ssh")
	if err != nil {
		t.Fatal(err)
	}
	defer release2()
	var tty models.ActiveSession
	if err := db.First(&tty, "session_id = ?", "tty").Error; err != nil || tty.LastActivityAt == nil || !tty.LastActivityAt.Equal(input) {
		t.Fatalf("terminal session registered with activity %v (%v)", tty.LastActivityAt, err)
	}
}
