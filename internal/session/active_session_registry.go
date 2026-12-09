package session

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"time"

	"goBastion/internal/config"
	"goBastion/internal/models"
	"goBastion/internal/sessionlive"
	"goBastion/internal/utils/system"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"
	"gorm.io/gorm"
)

const (
	activeSessionAdmissionTimeout  = 3 * time.Second
	activeSessionCleanupTimeout    = 2 * time.Second
	activeSessionAdmissionAttempts = 6
)

var errSessionLimitReached = errors.New("maximum concurrent sessions reached")

func registerActiveSession(db *gorm.DB, currentUser *models.User, sessionID, kind string) (func(), error) {
	if db == nil || currentUser == nil {
		return nil, errors.New("session registration requires database and actor")
	}
	instanceID := config.InstanceID()
	limit := config.Get().Session.MaxConcurrentSessions
	actor := snapshotActorAuthState(currentUser)
	identity, err := processIdentity(os.Getpid())
	if err != nil {
		return nil, fmt.Errorf("identify active session process: %w", err)
	}
	record := models.ActiveSession{
		SessionID:       sessionID,
		InstanceID:      instanceID,
		Username:        currentUser.Username,
		PID:             os.Getpid(),
		ProcessIdentity: identity,
		Kind:            kind,
		SourceIP:        truncate(system.ClientIPFromEnv(), 64),
	}
	if at, ok := terminalInputTime(); ok {
		record.LastActivityAt = &at
	}

	ctx, cancel := context.WithTimeout(context.Background(), activeSessionAdmissionTimeout)
	defer cancel()
	admit := func(tx *gorm.DB) error {
		if err := ctx.Err(); err != nil {
			return errors.New("session admission timed out")
		}
		// MFA and policy checks precede registration. Refuse an actor changed
		// since those checks before touching the registry or admitting a session.
		var fresh models.User
		if err := tx.First(&fresh, "id = ?", currentUser.ID).Error; err != nil {
			return fmt.Errorf("session actor unavailable: %w", err)
		}
		if fresh.Username != currentUser.Username || actor.revokedAgainst(fresh) {
			return errors.New("session actor authorization changed")
		}
		if err := ctx.Err(); err != nil {
			return errors.New("session admission timed out")
		}
		if err := cleanupStaleActiveSessions(tx, instanceID); err != nil {
			return fmt.Errorf("session registry unavailable: %w", err)
		}

		if limit > 0 {
			var activeCount int64
			if err := tx.Model(&models.ActiveSession{}).
				Where("instance_id = ?", instanceID).
				Count(&activeCount).Error; err != nil {
				return fmt.Errorf("session registry unavailable: %w", err)
			}
			if activeCount >= int64(limit) {
				return fmt.Errorf("%w on instance %s", errSessionLimitReached, instanceID)
			}
		}
		if err := ctx.Err(); err != nil {
			return errors.New("session admission timed out")
		}
		if err := tx.Create(&record).Error; err != nil {
			return fmt.Errorf("session registry unavailable: %w", err)
		}
		if err := ctx.Err(); err != nil {
			return errors.New("session admission timed out")
		}
		return nil
	}
	if err := retryAdmission(ctx, func() error {
		return db.WithContext(ctx).Transaction(admit, &sql.TxOptions{Isolation: sql.LevelSerializable})
	}); err != nil {
		if errors.Is(err, errSessionLimitReached) {
			return nil, err
		}
		return nil, errors.New("session registration denied")
	}

	return func() {
		releaseActiveSession(db, sessionID, activeSessionCleanupTimeout)
	}, nil
}

// retryAdmission replays a serializable transaction that the engine rolled back
// because of a concurrent admission. Every other failure is final.
func retryAdmission(ctx context.Context, transaction func() error) error {
	var err error
	for attempt := 1; ; attempt++ {
		if err = transaction(); err == nil || attempt == activeSessionAdmissionAttempts || !isTransactionConflict(err) {
			return err
		}
		// Spread simultaneous logins; this delay has no security role.
		jitter := time.Duration(time.Now().UnixNano() % int64(20*time.Millisecond))
		select {
		case <-ctx.Done():
			return err
		case <-time.After(time.Duration(attempt)*10*time.Millisecond + jitter):
		}
	}
}

func isTransactionConflict(err error) bool {
	var mysqlErr *mysql.MySQLError
	if errors.As(err, &mysqlErr) {
		return mysqlErr.Number == 1213 || mysqlErr.Number == 1205
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code == "40001" || pgErr.Code == "40P01"
	}
	return false
}

// releaseActiveSession must not hold a finished session open while waiting for
// the database. A failed cleanup leaves the row for local stale-process cleanup.
func releaseActiveSession(db *gorm.DB, sessionID string, timeout time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = db.WithContext(ctx).Where("session_id = ?", sessionID).Delete(&models.ActiveSession{}).Error
	}()
	// Keep teardown bounded even if a driver or callback ignores cancellation.
	select {
	case <-done:
	case <-ctx.Done():
	}
}

var (
	cleanupStaleActiveSessions = sessionlive.CleanupStale
	activeSessionProcessAlive  = sessionlive.Alive
	processIdentity            = sessionlive.ProcessIdentity
	processStartCounter        = sessionlive.StartCounter
)

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
