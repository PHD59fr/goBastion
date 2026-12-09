package session

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"os/user"
	"strconv"
	"syscall"

	"goBastion/internal/commands/ssh"
	"goBastion/internal/config"
	"goBastion/internal/models"
	"goBastion/internal/utils/dbConnector"
	"goBastion/internal/utils/system"
	"goBastion/internal/utils/validation"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// RunDBSupervisor authenticates sudo's actor independently of the unprivileged frontend.
func RunDBSupervisor(db *gorm.DB, log *slog.Logger, args []string) int {
	name := os.Getenv("SUDO_USER")
	uid := os.Getenv("SUDO_UID")
	reject := func(reason string) int {
		log.Warn("login_rejected", "user", name, "from", system.ClientIPFromEnv(), "protocol", "database", "reason", reason)
		fmt.Fprintln(os.Stderr, "⛔ Database session denied.")
		return 1
	}
	actor, err := user.Lookup(name)
	if os.Geteuid() != 0 || err != nil || !validation.IsValidUsername(name) || actor.Uid != uid || name == "root" {
		return reject("invalid sudo identity")
	}
	numeric, err := strconv.Atoi(uid)
	if err != nil || numeric < 1000 {
		return reject("invalid sudo identity")
	}
	var u models.User
	if err = db.Where(map[string]any{"username": name, "enabled": true, "system_user": false}).First(&u).Error; err != nil {
		return reject("account unavailable")
	}
	return superviseDB(db, log, u, args)
}

// dbPolicyDenial returns the reason the instance or account policy forbids a
// database session, or an empty string.
func dbPolicyDenial(u models.User) string {
	cfg := config.Get()
	switch {
	case !cfg.Database.Enabled:
		return "database access is disabled"
	case u.OSHOnly || cfg.ForceOSHOnly.Enabled:
		return "account is limited to -osh commands"
	case cfg.Maintenance.Enabled && !u.IsAdmin():
		return "bastion under maintenance"
	}
	return ""
}

// superviseDB applies policy to an already identified actor. Every refusal is
// audited and reported to the client.
func superviseDB(db *gorm.DB, log *slog.Logger, u models.User, args []string) int {
	id := uuid.NewString()
	_ = os.Setenv("GOB_SESSION_ID", id)
	log = log.With("session_id", id, "user", u.Username, "from", system.ClientIPFromEnv(), "protocol", "database")

	// Only a syntactically valid host is logged: the raw target is client input
	// and may carry credentials typed by mistake.
	if len(args) > 0 {
		if host := dbConnector.RequestedHost(args[0]); validation.IsValidHost(host) {
			log = log.With("target", host)
		}
	}
	deny := func(reason string) int {
		log.Warn("access_denied", "decision", "deny", "reason", reason)
		fmt.Fprintf(os.Stderr, "⛔ Database session denied: %s.\n", reason)
		return 1
	}
	// MFA helpers report their own failure to the client and count it.
	mfaDenied := func() int {
		log.Warn("session_admission_denied", "decision", "deny", "reason", "mfa verification failed")
		return 1
	}

	if reason := dbPolicyDenial(u); reason != "" {
		return deny(reason)
	}
	usage := func() int {
		log.Warn("session_admission_denied", "decision", "deny", "reason", "invalid arguments")
		fmt.Fprintln(os.Stderr, "⛔ Usage: bastion --db|-db [user@]host[:port[:protocol]] [--mysql|--pg|--redis] [--dbname name]")
		return 2
	}
	if len(args) < 1 {
		return usage()
	}
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--mysql", "--pg", "--redis":
		case "--dbname":
			i++
			if i >= len(args) {
				return usage()
			}
		default:
			return usage()
		}
	}
	if !checkMFA(db, &u, log) {
		return mfaDenied()
	}
	resolve := func() (models.DBAccessRight, error) {
		access, _, err := dbConnector.ResolveTargetDetailed(db, u, args[0], args[1:]...)
		return access, err
	}
	access, err := resolve()
	if err != nil {
		log.Warn("access_denied", "decision", "deny", "reason", "target resolution failed")
		fmt.Fprintln(os.Stderr, "⛔", err)
		return 1
	}
	// Re-check and re-resolve after authentication so a concurrent demotion or
	// ACL removal cannot leave an override cached across an MFA prompt.
	reauthorize := func() string {
		if err := refreshAuthenticatedUser(db, &u); err != nil {
			return "account authorization changed"
		}
		if reason := dbPolicyDenial(u); reason != "" {
			return reason
		}
		if access, err = resolve(); err != nil {
			return "target authorization changed"
		}
		return ""
	}
	if reason := reauthorize(); reason != "" {
		return deny(reason)
	}
	if access.MFARequired && (!u.TOTPEnabled || u.TOTPSecret == "") {
		if !ssh.CheckJITMFA(db, &u, log) {
			return mfaDenied()
		}
		if reason := reauthorize(); reason != "" {
			return deny(reason)
		}
	}
	release, err := registerActiveSession(db, &u, id, "db")
	if err != nil {
		reportSessionRegistrationError(log, u.Username, "db", err)
		return 1
	}
	defer release()
	ssh.DescribeSessionTarget(db, id, access.Host, strconv.FormatInt(access.Port, 10))
	if !recordAuthenticatedLogin(db, u, log) {
		return deny("login could not be recorded")
	}
	displayWelcome(u, welcomeDB)
	// The controller is root, so UID-based sync termination alone cannot revoke it.
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGHUP, syscall.SIGINT)
	defer cancel()
	startSessionHeartbeat(ctx, db, id, sessionHeartbeatInterval)
	authorize := dbSessionAuthorizationCheck(u, args[0], args[1:], access)
	baseline := snapshotActorAuthState(&u)
	monitor := startDBActorMonitor(ctx, db, u.ID, cancel, func(ctx context.Context, db *gorm.DB, fresh models.User) error {
		// Decide on the account already read before querying anything else.
		if baseline.revokedAgainst(fresh) {
			return errDBActorRevoked
		}
		if err := checkKillRequest(ctx, db, id); err != nil {
			return err
		}
		return authorize(ctx, db, fresh)
	})
	defer monitor.stop()
	sessionLog := log.With("target", access.Host, "access_source", access.Source)
	sessionLog.Info("db_session_start")
	err = connectDB(ctx, db, u, access)
	err = monitor.finish(ctx, err)
	reason, _ := monitor.reason.Load().(string)
	sessionLog.Info("db_session_end", "error", err, "revoked", monitor.revoked.Load(), "reason", reason)
	if reason != "" {
		fmt.Fprintln(os.Stderr, "⛔ Database session closed:", reason)
	}
	if err != nil {
		return 1
	}
	return 0
}
