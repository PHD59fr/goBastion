package ssh

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"goBastion/internal/models"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

func waitRevoked(t *testing.T, ctx context.Context, within time.Duration) {
	t.Helper()
	select {
	case <-ctx.Done():
		if !revoked(ctx) {
			t.Fatalf("context ended without revocation: %v", context.Cause(ctx))
		}
	case <-time.After(within):
		t.Fatal("session not revoked")
	}
}

func TestWatchAccessRevokesOnDenialAtNextCheck(t *testing.T) {
	var denied atomic.Bool
	var calls, revokes atomic.Int32
	ctx, stop := watchAccessWith(context.Background(), nil, 5*time.Millisecond, func(context.Context) error {
		calls.Add(1)
		if denied.Load() {
			return errNoAccess
		}
		return nil
	}, func() { revokes.Add(1) })
	defer stop()
	time.Sleep(30 * time.Millisecond)
	if ctx.Err() != nil {
		t.Fatal("revoked while access was granted")
	}
	before := calls.Load()
	denied.Store(true)
	waitRevoked(t, ctx, time.Second)
	if n := calls.Load() - before; n > 2 {
		t.Fatalf("denial needed %d checks; it must act on the next one", n)
	}
	if revokes.Load() != 1 {
		t.Fatalf("onRevoke ran %d times", revokes.Load())
	}
}

func TestWatchAccessToleratesBriefOutageButNotPersistentOne(t *testing.T) {
	var calls atomic.Int32
	ctx, stop := watchAccessWith(context.Background(), nil, 5*time.Millisecond, func(context.Context) error {
		if n := calls.Add(1); n == 3 {
			return nil
		}
		return errors.New("db down")
	}, func() {})
	defer stop()
	waitRevoked(t, ctx, time.Second)
	if calls.Load() < 5 {
		t.Fatalf("revoked after %d checks; a brief outage must be tolerated", calls.Load())
	}
}

func TestWatchAccessStopPreventsRevocation(t *testing.T) {
	var revokes atomic.Int32
	ctx, stop := watchAccessWith(context.Background(), nil, 5*time.Millisecond, func(context.Context) error {
		return errNoAccess
	}, func() { revokes.Add(1) })
	stop()
	time.Sleep(30 * time.Millisecond)
	if revokes.Load() != 0 || revoked(ctx) {
		t.Fatal("a stopped watch revoked the session")
	}
}

type blockedWriter struct{ release chan struct{} }

func (w blockedWriter) Write(p []byte) (int, error) { <-w.release; return len(p), nil }

func TestAnnounceBoundedDoesNotWaitForStalledClient(t *testing.T) {
	w := blockedWriter{release: make(chan struct{})}
	defer close(w.release)
	start := time.Now()
	announceBounded(w, "notice", 20*time.Millisecond)
	if time.Since(start) > 500*time.Millisecond {
		t.Fatal("notice blocked termination")
	}
	var buf bytes.Buffer
	announceBounded(&buf, "notice", time.Second)
	if buf.String() != "notice" {
		t.Fatalf("notice = %q", buf.String())
	}
	var _ io.Writer = w
}

func TestTerminateRevokedRemovesRegistrationThenExits(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "s.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&models.ActiveSession{}); err != nil {
		t.Fatal(err)
	}
	row := models.ActiveSession{SessionID: "11111111-2222-3333-4444-555555555555", InstanceID: "i", Username: "u", PID: os.Getpid(), Kind: "ssh"}
	if err := db.Create(&row).Error; err != nil {
		t.Fatal(err)
	}
	code := -1
	terminateRevoked(db, row.SessionID, time.Second, func(c int) { code = c })
	var n int64
	db.Model(&models.ActiveSession{}).Count(&n)
	if code != 1 || n != 0 {
		t.Fatalf("exit=%d rows=%d", code, n)
	}
}

// The watch must reach a decision from the real grant check, on every
// revocation path, without treating it as a lookup failure.
func TestAccessGrantedFollowsGrantLifecycle(t *testing.T) {
	t.Setenv("SSH_CLIENT", "10.1.2.3 12345 22")
	ssh := grantRequest{username: "deploy", host: "myserver", port: 22, protocol: "ssh"}

	t.Run("self access deleted", func(t *testing.T) {
		db := newTestDB(t)
		user := mustCreateUser(t, db, "alice", models.RoleUser)
		sa := models.SelfAccess{UserID: user.ID, Username: "deploy", Server: "myserver", Port: 22, Protocol: "ssh"}
		db.Create(&sa)
		if err := accessGranted(db, user, ssh); err != nil {
			t.Fatalf("granted: %v", err)
		}
		db.Delete(&sa)
		if err := accessGranted(db, user, ssh); !errors.Is(err, errNoAccess) {
			t.Fatalf("after delete: %v", err)
		}
	})
	t.Run("self access expired", func(t *testing.T) {
		db := newTestDB(t)
		user := mustCreateUser(t, db, "alice", models.RoleUser)
		past := time.Now().Add(-time.Minute)
		db.Create(&models.SelfAccess{UserID: user.ID, Username: "deploy", Server: "myserver", Port: 22, Protocol: "ssh", ExpiresAt: &past})
		if err := accessGranted(db, user, ssh); !errors.Is(err, errNoAccess) {
			t.Fatalf("expired: %v", err)
		}
	})
	t.Run("group membership removed", func(t *testing.T) {
		db := newTestDB(t)
		user := mustCreateUser(t, db, "alice", models.RoleUser)
		g := mustCreateGroup(t, db, "prod")
		mustAddUserToGroup(t, db, user.ID, g.ID, models.GroupRoleMember)
		mustCreateGroupAccess(t, db, g.ID, "*", "myserver", 22)
		if err := accessGranted(db, user, ssh); err != nil {
			t.Fatalf("granted: %v", err)
		}
		db.Where("user_id = ?", user.ID).Delete(&models.UserGroup{})
		if err := accessGranted(db, user, ssh); !errors.Is(err, errNoAccess) {
			t.Fatalf("after removal: %v", err)
		}
	})
	t.Run("guest grant removed", func(t *testing.T) {
		db := newTestDB(t)
		user := mustCreateUser(t, db, "guest", models.RoleUser)
		g := mustCreateGroup(t, db, "prod")
		mustAddUserToGroup(t, db, user.ID, g.ID, models.GroupRoleGuest)
		mustCreateGroupAccess(t, db, g.ID, "deploy", "myserver", 22)
		grant := models.GroupGuestAccess{GroupID: g.ID, UserID: user.ID, Username: "deploy", Server: "myserver", Port: 22, Protocol: "ssh"}
		db.Create(&grant)
		if err := accessGranted(db, user, ssh); err != nil {
			t.Fatalf("granted: %v", err)
		}
		db.Delete(&grant)
		if err := accessGranted(db, user, ssh); !errors.Is(err, errNoAccess) {
			t.Fatalf("after grant removal: %v", err)
		}
	})
	t.Run("source no longer allowed", func(t *testing.T) {
		db := newTestDB(t)
		user := mustCreateUser(t, db, "alice", models.RoleUser)
		mustCreateRestrictedSelfAccess(t, db, user.ID, "192.0.2.0/24")
		if err := accessGranted(db, user, ssh); !errors.Is(err, errNoAccess) {
			t.Fatalf("CIDR: %v", err)
		}
	})
	t.Run("new restricted entry does not revoke an existing grant", func(t *testing.T) {
		db := newTestDB(t)
		user := mustCreateUser(t, db, "alice", models.RoleUser)
		g := mustCreateGroup(t, db, "prod")
		mustAddUserToGroup(t, db, user.ID, g.ID, models.GroupRoleMember)
		mustCreateGroupAccess(t, db, g.ID, "deploy", "myserver", 22)
		// Ranked above the group entry by admission, but not usable from here.
		mustCreateRestrictedSelfAccess(t, db, user.ID, "192.0.2.0/24")
		if err := accessGranted(db, user, ssh); err != nil {
			t.Fatalf("granted: %v", err)
		}
	})
	t.Run("protocol must still match", func(t *testing.T) {
		db := newTestDB(t)
		user := mustCreateUser(t, db, "alice", models.RoleUser)
		db.Create(&models.SelfAccess{UserID: user.ID, Username: "deploy", Server: "myserver", Port: 22, Protocol: "scpdownload"})
		sftp := ssh
		sftp.protocol = "sftp"
		if err := accessGranted(db, user, sftp); !errors.Is(err, errNoAccess) {
			t.Fatalf("protocol: %v", err)
		}
	})
	t.Run("tcp proxy needs an ssh entry", func(t *testing.T) {
		db := newTestDB(t)
		user := mustCreateUser(t, db, "alice", models.RoleUser)
		tcp := grantRequest{host: "myserver", port: 22, tcpProxy: true}
		db.Create(&models.SelfAccess{UserID: user.ID, Username: "other", Server: "myserver", Port: 22, Protocol: "sftp"})
		if err := accessGranted(db, user, tcp); !errors.Is(err, errNoAccess) {
			t.Fatalf("tcp sftp-only: %v", err)
		}
		db.Create(&models.SelfAccess{UserID: user.ID, Username: "other", Server: "myserver", Port: 22, Protocol: "ssh"})
		if err := accessGranted(db, user, tcp); err != nil {
			t.Fatalf("tcp any account: %v", err)
		}
	})
	t.Run("admin override", func(t *testing.T) {
		db := newTestDB(t)
		admin := mustCreateUser(t, db, "root-admin", models.RoleAdmin)
		other := mustCreateUser(t, db, "bob", models.RoleUser)
		sa := models.SelfAccess{UserID: other.ID, Username: "deploy", Server: "myserver", Port: 22, Protocol: "ssh"}
		db.Create(&sa)
		if err := accessGranted(db, admin, ssh); err != nil {
			t.Fatalf("admin override: %v", err)
		}
		db.Delete(&sa)
		if err := accessGranted(db, admin, ssh); !errors.Is(err, errNoAccess) {
			t.Fatalf("admin after delete: %v", err)
		}
	})
	t.Run("lookup failure is not a decision", func(t *testing.T) {
		db := newTestDB(t)
		user := mustCreateUser(t, db, "alice", models.RoleUser)
		if err := db.Migrator().DropTable(&models.SelfAccess{}); err != nil {
			t.Fatal(err)
		}
		if err := accessGranted(db, user, ssh); err == nil || errors.Is(err, errNoAccess) {
			t.Fatalf("lookup failure: %v", err)
		}
	})
}

func TestAccessFilterDenialsMatchErrNoAccess(t *testing.T) {
	db := newTestDB(t)
	user := mustCreateUser(t, db, "alice", models.RoleUser)
	t.Setenv("SSH_CLIENT", "203.0.113.5 12345 22")
	if _, err := accessFilter(db, user, "deploy", "myserver", "22", "ssh"); !errors.Is(err, errNoAccess) {
		t.Fatalf("no entry: %v", err)
	}
	mustCreateRestrictedSelfAccess(t, db, user.ID, "10.0.0.0/8")
	if _, err := accessFilter(db, user, "deploy", "myserver", "22", "ssh"); !errors.Is(err, errNoAccess) {
		t.Fatalf("CIDR: %v", err)
	}
	if _, err := tcpProxyAccessFilter(db, nil, user, "myserver", 22); !errors.Is(err, errNoAccess) {
		t.Fatalf("tcp: %v", err)
	}
}

func TestWatchWithRealGrantCheckRevokesDeletedAccess(t *testing.T) {
	t.Setenv("SSH_CLIENT", "10.1.2.3 12345 22")
	// A file database: the watch queries from another goroutine, and each
	// pooled connection to ":memory:" would open a separate empty database.
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "grants.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&models.User{}, &models.Group{}, &models.UserGroup{}, &models.SelfAccess{}, &models.GroupAccess{}, &models.GroupGuestAccess{}); err != nil {
		t.Fatal(err)
	}
	user := mustCreateUser(t, db, "alice", models.RoleUser)
	sa := models.SelfAccess{UserID: user.ID, Username: "deploy", Server: "myserver", Port: 22, Protocol: "ssh"}
	if err := db.Create(&sa).Error; err != nil {
		t.Fatal(err)
	}
	req := grantRequest{username: "deploy", host: "myserver", port: 22, protocol: "ssh"}
	ctx, stop := watchAccessWith(context.Background(), nil, 10*time.Millisecond, func(ctx context.Context) error {
		return accessGranted(db.WithContext(ctx), user, req)
	}, func() {})
	defer stop()
	time.Sleep(40 * time.Millisecond)
	if ctx.Err() != nil {
		t.Fatal("revoked while granted")
	}
	if err := db.Delete(&sa).Error; err != nil {
		t.Fatal(err)
	}
	waitRevoked(t, ctx, 2*time.Second)
}

func TestSessionTargetValue(t *testing.T) {
	for _, tc := range []struct{ host, port, want string }{
		{"db.example.com", "22", "db.example.com:22"},
		{"[2001:db8::1]", "2222", "[2001:db8::1]:2222"},
		{"2001:db8::1", "22", "[2001:db8::1]:22"},
		{"bad host", "22", ""},
		{"host\x1b[31m", "22", ""},
		{"host", "0", ""},
		{"host", "65536", ""},
		{"host", "22; rm", ""},
		{"", "22", ""},
	} {
		got, ok := sessionTargetValue(tc.host, tc.port)
		if got != tc.want || ok != (tc.want != "") {
			t.Errorf("%q %q: got %q %v", tc.host, tc.port, got, ok)
		}
	}
}

func TestDescribeSessionTargetUpdatesOnlyValidTargets(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "s.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&models.ActiveSession{}); err != nil {
		t.Fatal(err)
	}
	row := models.ActiveSession{SessionID: "11111111-2222-3333-4444-555555555555", InstanceID: "i", Username: "u", PID: 1, Kind: "ssh"}
	db.Create(&row)
	DescribeSessionTarget(db, row.SessionID, "evil\nhost", "22")
	var got models.ActiveSession
	db.First(&got, "session_id = ?", row.SessionID)
	if got.Target != "" {
		t.Fatalf("invalid target stored: %q", got.Target)
	}
	DescribeSessionTarget(db, row.SessionID, "10.0.0.5", "2222")
	db.First(&got, "session_id = ?", row.SessionID)
	if got.Target != "10.0.0.5:2222" {
		t.Fatalf("target = %q", got.Target)
	}
}
