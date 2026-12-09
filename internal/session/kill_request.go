package session

import (
	"context"
	"errors"
	"time"

	"goBastion/internal/models"

	"gorm.io/gorm"
)

const sessionHeartbeatInterval = 30 * time.Second

// startSessionHeartbeat refreshes updated_at so that administrators can tell a
// running session of another instance from an abandoned registration. It runs
// apart from the authorization checks: a slow write must not end a session.
func startSessionHeartbeat(ctx context.Context, db *gorm.DB, sessionID string, interval time.Duration) {
	if sessionID == "" {
		return
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				writeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
				update := map[string]any{"updated_at": now}
				if at, ok := terminalInputTime(); ok {
					update["last_activity_at"] = at
				}
				_ = db.WithContext(writeCtx).Model(&models.ActiveSession{}).Where("session_id = ?", sessionID).UpdateColumns(update).Error
				cancel()
			}
		}
	}()
}

var errSessionKillRequested = errors.New("session stopped by an administrator")

// checkKillRequest returns an error when an administrator asked this session to
// stop, or when the registry cannot be read. A missing row is not a request.
func checkKillRequest(ctx context.Context, db *gorm.DB, sessionID string) error {
	if sessionID == "" {
		return nil
	}
	var rows []models.ActiveSession
	if err := db.WithContext(ctx).Select("kill_requested_by").Where("session_id = ?", sessionID).Limit(1).Find(&rows).Error; err != nil {
		return err
	}
	if len(rows) == 1 && rows[0].KillRequestedBy != "" {
		return errSessionKillRequested
	}
	return nil
}
