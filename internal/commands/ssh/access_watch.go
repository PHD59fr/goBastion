package ssh

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"time"

	"goBastion/internal/models"
	"goBastion/internal/utils/system"
	"goBastion/internal/utils/validation"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

const (
	accessWatchInterval = 3 * time.Second
	accessWatchTimeout  = 2 * time.Second
	// accessWatchErrors is how many consecutive failed lookups end a session.
	accessWatchErrors = 3
	// accessRevokeNoticeTimeout bounds the notice written to a client that may
	// have stopped reading.
	accessRevokeNoticeTimeout = 200 * time.Millisecond
	// accessRevokeGrace is how long the session has to stop through its
	// context (removing the key file and finalizing the recording) before the
	// process is terminated.
	accessRevokeGrace = 5 * time.Second
)

// errNoAccess marks a decision that no access entry authorizes the request,
// as opposed to a lookup failure.
var errNoAccess = errors.New("no access entry authorizes this request")

// errAccessRevoked is the cause of a session context cancelled by watchAccess.
var errAccessRevoked = errors.New("access revoked")

// deniedError is an access denial whose message is shown to the user.
type deniedError struct{ msg string }

func (e deniedError) Error() string        { return e.msg }
func (e deniedError) Is(target error) bool { return target == errNoAccess }

func denied(format string, args ...any) error {
	return deniedError{msg: fmt.Sprintf(format, args...)}
}

// watchAccess cancels the returned context when the grant that admitted a
// proxied session disappears (access deleted or expired, source address no
// longer allowed, group membership or guest grant removed). A failed lookup is
// tolerated briefly; a persistent failure also ends the session, as the
// admission decision can no longer be confirmed. The session must stop through
// the context; the process is terminated if it has not exited after
// accessRevokeGrace. The returned function stops the watch.
func watchAccess(db *gorm.DB, log *slog.Logger, check func(ctx context.Context) error) (context.Context, func()) {
	return watchAccessWith(context.Background(), log, accessWatchInterval, check, func() {
		announceBounded(os.Stderr, "\r\n⛔ Session closed: access revoked\r\n", accessRevokeNoticeTimeout)
		go func() {
			time.Sleep(accessRevokeGrace)
			terminateRevoked(db, os.Getenv("GOB_SESSION_ID"), accessWatchTimeout, os.Exit)
		}()
	})
}

// watchAccessWith runs the watch. onRevoke runs once, before the context is
// cancelled with errAccessRevoked.
func watchAccessWith(parent context.Context, log *slog.Logger, interval time.Duration, check func(ctx context.Context) error, onRevoke func()) (context.Context, func()) {
	session, cancelSession := context.WithCancelCause(parent)
	poll, stopPoll := context.WithCancel(session)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		failures := 0
		for {
			select {
			case <-poll.Done():
				return
			case <-ticker.C:
			}
			qctx, qcancel := context.WithTimeout(poll, accessWatchTimeout)
			err := check(qctx)
			qcancel()
			if poll.Err() != nil {
				return
			}
			switch {
			case err == nil:
				failures = 0
				continue
			case errors.Is(err, errNoAccess):
			default:
				if failures++; failures < accessWatchErrors {
					continue
				}
			}
			if log != nil {
				reason := "access revoked"
				if !errors.Is(err, errNoAccess) {
					reason = "access check failed"
				}
				log.Warn("session_revoked", slog.String("reason", reason))
			}
			onRevoke()
			cancelSession(errAccessRevoked)
			return
		}
	}()
	return session, func() {
		stopPoll()
		<-done
		cancelSession(nil)
	}
}

// revoked reports whether ctx was cancelled by watchAccess.
func revoked(ctx context.Context) bool {
	return errors.Is(context.Cause(ctx), errAccessRevoked)
}

// announceBounded writes msg without letting a client that stopped reading
// postpone the termination.
func announceBounded(w io.Writer, msg string, timeout time.Duration) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.WriteString(w, msg)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}

// terminateRevoked is the hard fallback when a revoked session did not stop
// through its context: bounded registry cleanup, then exit.
func terminateRevoked(db *gorm.DB, sessionID string, timeout time.Duration, exit func(int)) {
	if db != nil && sessionID != "" {
		done := make(chan struct{})
		go func() {
			defer close(done)
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			_ = db.WithContext(ctx).Where("session_id = ?", sessionID).Delete(&models.ActiveSession{}).Error
		}()
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		select {
		case <-done:
		case <-timer.C:
		}
	}
	exit(1)
}

// grantRequest describes what a running session was admitted for.
type grantRequest struct {
	username string // target account; ignored when anyUsername is set
	host     string
	port     int64
	protocol string
	// tcpProxy selects the raw -W rules: protocol ssh only, any target account,
	// and admin override only when no own entry matched before filtering.
	tcpProxy bool
}

// accessGranted reports whether an access entry still authorizes req. It
// returns nil, an error matching errNoAccess, or a lookup error. It applies
// the admission filters (expiry, protocol, source CIDR of each entry, guest
// grants, active groups, admin override) to every matching entry rather than
// to the highest-ranked one, and it neither reads nor decrypts egress keys.
func accessGranted(db *gorm.DB, user models.User, req grantRequest) error {
	now := time.Now()
	clientIP := system.ClientIPFromEnv()
	hosts := validation.HostReferences(req.host)
	protocol := req.protocol
	if req.tcpProxy || protocol == "" {
		protocol = "ssh"
	}
	match := func(q *gorm.DB) *gorm.DB {
		q = q.Where("server IN ? AND port = ? AND (expires_at IS NULL OR expires_at > ?) AND (protocol = 'ssh' OR protocol = ?)",
			hosts, req.port, now, protocol)
		if !req.tcpProxy {
			q = q.Where("(username = ? OR username = '*')", req.username)
		}
		return q
	}

	var self []models.SelfAccess
	if err := match(db.Where("user_id = ?", user.ID)).Find(&self).Error; err != nil {
		return fmt.Errorf("check personal accesses: %w", err)
	}
	for _, sa := range self {
		if ipAllowed(clientIP, sa.AllowedFrom) {
			return nil
		}
	}

	var memberships []models.UserGroup
	if err := db.Scopes(models.ActiveGroup).Where("user_id = ?", user.ID).Find(&memberships).Error; err != nil {
		return fmt.Errorf("check group memberships: %w", err)
	}
	groupIDs := make([]uuid.UUID, 0, len(memberships))
	guest := make(map[uuid.UUID]bool, len(memberships))
	for _, m := range memberships {
		groupIDs = append(groupIDs, m.GroupID)
		if m.Role == models.GroupRoleGuest {
			guest[m.GroupID] = true
		}
	}
	var group []models.GroupAccess
	if len(groupIDs) > 0 {
		if err := match(db.Where("group_id IN ?", groupIDs)).Scopes(models.ActiveGroup).Find(&group).Error; err != nil {
			return fmt.Errorf("check group accesses: %w", err)
		}
	}
	grantGroups := map[uuid.UUID]bool{}
	if len(guest) > 0 && len(group) > 0 {
		q := db.Where("user_id = ? AND server IN ? AND port = ? AND (protocol = 'ssh' OR protocol = ?) AND (expires_at IS NULL OR expires_at > ?)",
			user.ID, hosts, req.port, protocol, now)
		if !req.tcpProxy {
			q = q.Where("username = ?", req.username)
		}
		var grants []models.GroupGuestAccess
		if err := q.Find(&grants).Error; err != nil {
			return fmt.Errorf("check guest grants: %w", err)
		}
		for _, g := range grants {
			if ipAllowed(clientIP, g.AllowedFrom) {
				grantGroups[g.GroupID] = true
			}
		}
	}
	own := len(self)
	if req.tcpProxy {
		own += len(group)
	}
	for _, ga := range group {
		if guest[ga.GroupID] && !grantGroups[ga.GroupID] {
			continue
		}
		if !req.tcpProxy {
			own++
		}
		if ipAllowed(clientIP, ga.AllowedFrom) {
			return nil
		}
	}

	if user.Role == models.RoleAdmin && own == 0 {
		var anySelf []models.SelfAccess
		if err := match(db).Find(&anySelf).Error; err != nil {
			return fmt.Errorf("check admin personal accesses: %w", err)
		}
		for _, sa := range anySelf {
			if ipAllowed(clientIP, sa.AllowedFrom) {
				return nil
			}
		}
		var anyGroup []models.GroupAccess
		if err := match(db).Scopes(models.ActiveGroup).Find(&anyGroup).Error; err != nil {
			return fmt.Errorf("check admin group accesses: %w", err)
		}
		for _, ga := range anyGroup {
			if ipAllowed(clientIP, ga.AllowedFrom) {
				return nil
			}
		}
	}
	return errNoAccess
}
