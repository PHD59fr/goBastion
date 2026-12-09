package session

import (
	"context"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"time"

	"goBastion/internal/models"
	"goBastion/internal/utils/sshConnector"

	"github.com/go-sql-driver/mysql"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

type actorAuthState struct {
	enabled         bool
	revocationEpoch int64
	systemUser      bool
	role            string
	oshOnly         bool
	superOwner      bool
	passwordHash    string
	totpEnabled     bool
	totpSecret      string
}

const (
	sessionRevocationCleanupTimeout = 2 * time.Second
	revocationNoticeTimeout         = 200 * time.Millisecond
)

// announceRevocation tells the user why the session closes. A client that stopped
// reading must not postpone the termination.
func announceRevocation(w io.Writer, reason string, timeout time.Duration) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = fmt.Fprintf(w, "\r\n⛔ Session closed: %s\r\n", reason)
	}()
	select {
	case <-done:
	case <-time.After(timeout):
	}
}

func snapshotActorAuthState(u *models.User) actorAuthState {
	if u == nil {
		return actorAuthState{}
	}
	return actorAuthState{
		enabled:         u.Enabled,
		revocationEpoch: u.RevocationEpoch,
		systemUser:      u.SystemUser,
		role:            u.Role,
		oshOnly:         u.OSHOnly,
		superOwner:      u.SuperOwner,
		passwordHash:    u.PasswordHash,
		totpEnabled:     u.TOTPEnabled,
		totpSecret:      u.TOTPSecret,
	}
}

func (s actorAuthState) revokedAgainst(fresh models.User) bool {
	if !fresh.Enabled || fresh.SystemUser {
		return true
	}
	if s.enabled != fresh.Enabled || s.revocationEpoch != fresh.RevocationEpoch || s.systemUser != fresh.SystemUser || s.role != fresh.Role || s.oshOnly != fresh.OSHOnly || s.superOwner != fresh.SuperOwner {
		return true
	}
	if s.passwordHash != fresh.PasswordHash || s.totpEnabled != fresh.TOTPEnabled || s.totpSecret != fresh.TOTPSecret {
		return true
	}
	return false
}

// sessionRevocationReason gives a fixed label for the audit log: the underlying
// error may contain connection details.
func sessionRevocationReason(err, queryErr error) string {
	var netErr net.Error
	switch {
	case err == nil:
		return "account authorization changed"
	case errors.Is(err, errSessionKillRequested):
		return errSessionKillRequested.Error()
	case errors.Is(queryErr, context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded):
		return "authorization check timed out"
	case errors.Is(err, gorm.ErrRecordNotFound):
		return "account no longer exists"
	case errors.Is(err, driver.ErrBadConn) || errors.Is(err, mysql.ErrInvalidConn) ||
		errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) || errors.As(err, &netErr):
		return "bastion database connection lost"
	default:
		return "authorization check failed"
	}
}

// terminateRevokedSession performs a bounded, best-effort session-registry
// cleanup and then terminates the process. The cleanup runs in a separate
// goroutine so a stalled database call cannot suppress termination, and the
// caller waits at most timeout before exiting and closing the SSH transport.
func terminateRevokedSession(db *gorm.DB, sessionID string, log *slog.Logger, timeout time.Duration, exit func(int)) {
	if sessionID != "" {
		done := make(chan struct{})
		go func() {
			defer close(done)
			cleanupCtx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			_ = db.WithContext(cleanupCtx).Where("session_id = ?", sessionID).Delete(&models.ActiveSession{}).Error
		}()
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		select {
		case <-done:
		case <-timer.C:
			if log != nil {
				log.Warn("session_revocation_cleanup_timeout", slog.String("reason", "session registry cleanup exceeded its deadline"))
			}
		}
	}
	exit(1)
}

// revocationStopGrace is how long a running SSH connection has to tear down
// (remove its temporary key, finalize its recording) before the process exits.
const revocationStopGrace = 5 * time.Second

// exitAfterConnectionStop gives a running outgoing SSH connection the chance to
// clean up, then ends the process. With no connection it exits immediately.
func exitAfterConnectionStop(code int) {
	if sshConnector.RequestStop() {
		time.Sleep(revocationStopGrace)
	}
	os.Exit(code)
}

// startSessionActorMonitor enforces local revocation for the session lifetime.
// It polls the actor's authorization-relevant state and terminates the process
// if the account is no longer authorized or its authenticated factors changed.
// This is a best-effort local control; it does not provide distributed
// revocation guarantees.
func startSessionActorMonitor(ctx context.Context, db *gorm.DB, actorID uuid.UUID, sessionID string, initial models.User, log *slog.Logger) (stop func()) {
	baseline := snapshotActorAuthState(&initial)
	ctx, cancel := context.WithCancel(ctx)
	startSessionHeartbeat(ctx, db, sessionID, sessionHeartbeatInterval)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		grace := newOutageGrace()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				queryCtx, qcancel := context.WithTimeout(ctx, time.Second)
				var fresh models.User
				err := db.WithContext(queryCtx).First(&fresh, "id = ?", actorID).Error
				// A changed account is a decision: no later failure may hide it.
				changed := err == nil && baseline.revokedAgainst(fresh)
				if err == nil && !changed {
					err = checkKillRequest(queryCtx, db, sessionID)
					if err == nil {
						err = queryCtx.Err()
					}
				}
				queryErr := queryCtx.Err()
				qcancel()
				if ctx.Err() != nil {
					return
				}
				if err != nil && grace.tolerates(err) {
					continue
				}
				if err != nil || changed {
					reason := sessionRevocationReason(err, queryErr)
					if log != nil {
						log.Warn("session_revoked", slog.String("reason", reason))
					}
					announceRevocation(os.Stderr, reason, revocationNoticeTimeout)
					// Best-effort cleanup of the local session registration before
					// forced termination. Process-exit cleanup may not run, but this
					// cleanup must never delay termination: a stalled database or
					// saturated pool is bounded and process exit closes the transport.
					terminateRevokedSession(db, sessionID, log, sessionRevocationCleanupTimeout, exitAfterConnectionStop)
					return
				}
				grace.succeeded()
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}
