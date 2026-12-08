package session

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"goBastion/internal/models"
	"goBastion/internal/utils/dbConnector"

	"gorm.io/gorm"
)

// withoutOutageGrace makes the first failed check final.
func withoutOutageGrace(t *testing.T) {
	t.Helper()
	setOutageGrace(t, 0)
}

func setOutageGrace(t *testing.T, limit time.Duration) {
	t.Helper()
	previous := databaseOutageGrace
	databaseOutageGrace = limit
	t.Cleanup(func() { databaseOutageGrace = previous })
}

func TestOutageGraceNeverDelaysDecisions(t *testing.T) {
	grace := newOutageGrace()
	for _, verdict := range []error{errSessionKillRequested, errDBActorRevoked, errDBTargetChanged, gorm.ErrRecordNotFound} {
		if grace.tolerates(verdict) {
			t.Errorf("decision %v was delayed", verdict)
		}
	}
	if !grace.tolerates(context.DeadlineExceeded) {
		t.Error("a single timeout was not tolerated")
	}
	grace.lastSuccess = time.Now().Add(-grace.limit)
	if grace.tolerates(context.DeadlineExceeded) {
		t.Error("an outage longer than the limit was tolerated")
	}
}

func TestDBActorMonitorSurvivesTransientFailureButNotAnOutage(t *testing.T) {
	setOutageGrace(t, 300*time.Millisecond)
	db, _, actor := actorMonitorFixture(t)
	var failing atomic.Bool
	checked := make(chan struct{}, 1)
	monitor, ticks, sessionCtx := testDBActorMonitor(t, t.Context(), db, actor, time.Second,
		func(context.Context, *gorm.DB, models.User) error {
			defer func() { checked <- struct{}{} }()
			if failing.Load() {
				return errors.New("database unavailable")
			}
			return nil
		})
	poll := func() {
		ticks <- time.Now()
		awaitActorMonitor(t, checked)
	}
	failing.Store(true)
	poll()
	failing.Store(false)
	poll()
	if monitor.revoked.Load() || sessionCtx.Err() != nil {
		t.Fatal("transient failure ended the session")
	}
	failing.Store(true)
	time.Sleep(400 * time.Millisecond)
	ticks <- time.Now()
	awaitActorMonitor(t, monitor.done)
	if !monitor.revoked.Load() || sessionCtx.Err() == nil {
		t.Fatal("lasting outage kept the session open")
	}
}

func TestDBAuthorizationUnreadablePolicyIsNotARevocation(t *testing.T) {
	db, pool, actor := actorMonitorFixture(t)
	check := dbSessionAuthorizationCheck(actor, "some-alias", nil, models.DBAccessRight{})
	if err := pool.Close(); err != nil {
		t.Fatal(err)
	}
	if err := check(t.Context(), db, actor); !errors.Is(err, errDBCheckUnavailable) {
		t.Fatalf("unreadable policy = %v, want unavailable", err)
	}
	if _, err := dbConnector.ResolveTarget(db, actor, "some-alias"); errors.Is(err, dbConnector.ErrNoAccess) {
		t.Fatal("database failure was reported as missing access")
	}
}
