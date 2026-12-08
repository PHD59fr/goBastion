package session

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"goBastion/internal/models"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

const (
	dbActorPollInterval = time.Second
	dbActorQueryTimeout = time.Second
)

var (
	errDBActorRevoked  = errors.New("database session authorization revoked")
	errDBTargetChanged = errors.New("database session target authorization changed")
	// errDBCheckUnavailable replaces resolver diagnostics, which may contain
	// target configuration.
	errDBCheckUnavailable = errors.New("database session authorization check unavailable")
)

// revocationReason gives a fixed label for the audit log: the underlying error
// may contain target configuration.
func revocationReason(err, queryErr error) string {
	switch {
	case err == nil:
		return "account disabled"
	case errors.Is(err, errDBTargetChanged):
		return "target access changed"
	case errors.Is(err, errDBActorRevoked):
		return "account or access revoked"
	default:
		return sessionRevocationReason(err, queryErr)
	}
}

// dbActorMonitor checks actor state and, for the production supervisor, the
// selected target grant. Polling shared DB state bounds revocation latency;
// it does not make admission and revocation atomic.
type dbActorMonitor struct {
	cancel             context.CancelFunc
	done               chan struct{}
	revoked            atomic.Bool
	reason             atomic.Value
	checkAuthorization func(context.Context, *gorm.DB, models.User) error
}

func startDBActorMonitor(parent context.Context, db *gorm.DB, actorID uuid.UUID, revoke context.CancelFunc, checks ...func(context.Context, *gorm.DB, models.User) error) *dbActorMonitor {
	ctx, cancel := context.WithCancel(parent)
	monitor := &dbActorMonitor{cancel: cancel, done: make(chan struct{})}
	if len(checks) > 0 {
		monitor.checkAuthorization = checks[0]
	}
	go func() {
		defer close(monitor.done)
		ticker := time.NewTicker(dbActorPollInterval)
		defer ticker.Stop()
		monitor.run(ctx, db, actorID, ticker.C, dbActorQueryTimeout, revoke)
	}()
	return monitor
}

// stop cancels an in-flight lookup and waits for the worker before admission
// registration is released. The database driver must honor query contexts.
func (m *dbActorMonitor) stop() {
	m.cancel()
	<-m.done
}

// finish retains a failed authorization decision even when the connector treats
// the recorder's cancellation exit as successful completion.
func (m *dbActorMonitor) finish(ctx context.Context, sessionErr error) error {
	m.stop()
	if sessionErr != nil {
		return sessionErr
	}
	if m.revoked.Load() {
		return errDBActorRevoked
	}
	return ctx.Err()
}

func (m *dbActorMonitor) run(ctx context.Context, db *gorm.DB, actorID uuid.UUID, ticks <-chan time.Time, queryTimeout time.Duration, revoke context.CancelFunc) {
	grace := newOutageGrace()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticks:
			queryCtx, cancel := context.WithTimeout(ctx, queryTimeout)
			var fresh models.User
			err := db.WithContext(queryCtx).First(&fresh, "id = ?", actorID).Error
			disabled := err == nil && (!fresh.Enabled || fresh.SystemUser)
			if err == nil && !disabled {
				if m.checkAuthorization != nil {
					err = m.checkAuthorization(queryCtx, db, fresh)
				}
				if err == nil {
					err = queryCtx.Err()
				}
			}
			queryErr := queryCtx.Err()
			cancel()
			// Session teardown also cancels pending queries; it is not an
			// account revocation and must not be logged as one.
			if ctx.Err() != nil {
				return
			}
			if err != nil && grace.tolerates(err) {
				continue
			}
			if err != nil || disabled {
				m.reason.Store(revocationReason(err, queryErr))
				m.revoked.Store(true)
				revoke()
				return
			}
			grace.succeeded()
		}
	}
}
