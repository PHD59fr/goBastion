package ssh

import (
	"context"
	"net"
	"os"
	"strconv"
	"time"

	"goBastion/internal/models"
	"goBastion/internal/utils/validation"

	"gorm.io/gorm"
)

const (
	sessionTargetTimeout = 2 * time.Second
	sessionTargetMaxLen  = 255
)

// DescribeSessionTarget records the admitted destination (host:port, after
// alias resolution) of a registered session for adminListSessions. It is
// display-only: a value that is not a plain host and port is dropped, and a
// failure never affects the session.
func DescribeSessionTarget(db *gorm.DB, sessionID, host, port string) {
	target, ok := sessionTargetValue(host, port)
	if db == nil || sessionID == "" || !ok {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), sessionTargetTimeout)
	defer cancel()
	_ = db.WithContext(ctx).Model(&models.ActiveSession{}).Where("session_id = ?", sessionID).UpdateColumn("target", target).Error
}

func sessionTargetValue(host, port string) (string, bool) {
	host = validation.UnbracketHost(host)
	if !validation.IsValidHost(host) {
		return "", false
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", false
	}
	target := net.JoinHostPort(host, strconv.Itoa(n))
	if len(target) > sessionTargetMaxLen {
		return "", false
	}
	return target, true
}

func describeCurrentSession(db *gorm.DB, host, port string) {
	DescribeSessionTarget(db, os.Getenv("GOB_SESSION_ID"), host, port)
}
