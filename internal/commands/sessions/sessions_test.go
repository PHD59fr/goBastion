package sessions

import (
	"io"
	"log/slog"
	"testing"
	"time"

	"goBastion/internal/config"
	"goBastion/internal/models"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestKillRequestsOnlyTheSelectedSessions(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:kill_sessions?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&models.ActiveSession{}); err != nil {
		t.Fatal(err)
	}
	for _, s := range []models.ActiveSession{
		{SessionID: "aaaaaaaa-1111", InstanceID: "i", Username: "bob", Kind: "ssh"},
		{SessionID: "aaaaaaaa-2222", InstanceID: "i", Username: "bob", Kind: "db"},
		{SessionID: "bbbbbbbb-3333", InstanceID: "i", Username: "carol", Kind: "ssh"},
	} {
		if err := db.Create(&s).Error; err != nil {
			t.Fatal(err)
		}
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	requested := func() int64 {
		var n int64
		if err := db.Model(&models.ActiveSession{}).Where("kill_requested_by = ?", "root-admin").Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		return n
	}
	admin := &models.User{Username: "root-admin", Role: models.RoleAdmin}
	user := &models.User{Username: "bob", Role: models.RoleUser}

	if err := Kill(db, user, log, []string{"--user", "carol"}); err == nil {
		t.Fatal("a non-administrator stopped a session")
	}
	if err := List(db, user, nil); err == nil {
		t.Fatal("a non-administrator listed sessions")
	}
	for _, args := range [][]string{
		nil,
		{"--id", "aaaaaaaa"}, // ambiguous
		{"--id", "%%%%%%%%"},
		{"--id", "aaaa"},
		{"--id", "cccccccc"},
		{"--id", "bbbbbbbb", "--user", "bob"},
	} {
		if err := Kill(db, admin, log, args); err == nil {
			t.Fatalf("accepted %q", args)
		}
	}
	if requested() != 0 {
		t.Fatal("a refused request stopped a session")
	}
	if err := Kill(db, admin, log, []string{"--id", "aaaaaaaa-1"}); err != nil || requested() != 1 {
		t.Fatalf("by id: %v, %d", err, requested())
	}
	if err := Kill(db, admin, log, []string{"--user", "bob"}); err != nil || requested() != 2 {
		t.Fatalf("by user: %v, %d", err, requested())
	}
	if err := List(db, admin, nil); err != nil {
		t.Fatal(err)
	}
}

func TestListDropsDeadLocalSessions(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:dead_sessions?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&models.ActiveSession{}); err != nil {
		t.Fatal(err)
	}
	for _, s := range []models.ActiveSession{
		{SessionID: "local-dead", InstanceID: config.InstanceID(), Username: "bob", Kind: "ssh"},
		{SessionID: "remote", InstanceID: "elsewhere", Username: "bob", Kind: "ssh"},
	} {
		if err := db.Create(&s).Error; err != nil {
			t.Fatal(err)
		}
	}
	admin := &models.User{Username: "root-admin", Role: models.RoleAdmin}
	if err := List(db, admin, nil); err != nil {
		t.Fatal(err)
	}
	var rows []models.ActiveSession
	if err := db.Find(&rows).Error; err != nil || len(rows) != 1 || rows[0].SessionID != "remote" {
		t.Fatalf("registry after listing: %v %v", rows, err)
	}
	if silent(rows[0]) {
		t.Fatal("a fresh registration is reported silent")
	}
	rows[0].UpdatedAt = time.Now().Add(-time.Hour)
	if !silent(rows[0]) {
		t.Fatal("an abandoned registration is not reported")
	}
}

func TestIdleAndDuration(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if got := idle(models.ActiveSession{SourceIP: "10.0.0.1"}, now); got != "-" {
		t.Fatalf("no terminal: %q", got)
	}
	at := now.Add(-90 * time.Second)
	if got := idle(models.ActiveSession{LastActivityAt: &at}, now); got != "1m30s" {
		t.Fatalf("idle = %q", got)
	}
	future := now.Add(time.Minute)
	if got := idle(models.ActiveSession{LastActivityAt: &future}, now); got != "0s" {
		t.Fatalf("clock skew: %q", got)
	}
	for d, want := range map[time.Duration]string{
		5 * time.Second:               "5s",
		2*time.Hour + 3*time.Minute:   "2h03m",
		50*time.Hour + 30*time.Minute: "2d02h",
	} {
		if got := duration(d); got != want {
			t.Errorf("duration(%v) = %q, want %q", d, got, want)
		}
	}
}
