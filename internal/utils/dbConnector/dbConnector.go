package dbConnector

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"goBastion/internal/config"
	"goBastion/internal/dbsandbox"
	"goBastion/internal/models"
	"goBastion/internal/recording"
	"goBastion/internal/recording/archive"
	"goBastion/internal/telemetry"
	"goBastion/internal/utils"
	"goBastion/internal/utils/cryptokey"
	"goBastion/internal/utils/sessionlimit"
	"goBastion/internal/utils/system"
	"goBastion/internal/utils/validation"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

const (
	scoreDBAdminOverride = 0
	scoreDBGroupWildcard = 1
	scoreDBSelfWildcard  = 2
	scoreDBGroupExact    = 3
	scoreDBSelfExact     = 4
)

type dbCandidate struct {
	access  models.DBAccessRight
	score   int
	expired bool
}

type ResolutionDetails struct {
	RequestedTarget   string
	RequestedUser     string
	RequestedHost     string
	RequestedPort     int64
	RequestedProtocol string
	RequestedDatabase string

	AliasResolved bool
	AliasName     string
	AliasHost     string
	AliasPort     int64
	AliasProtocol string

	EffectiveUser     string
	EffectiveHost     string
	EffectivePort     int64
	EffectiveProtocol string
	EffectiveDatabase string

	AccessSource string
}

// Connect launches a database client wrapped in ttyrec for session recording.
var sandboxCommand = dbsandbox.Command

var errIdleTimeout = errors.New("DB session idle timeout")

func sessionLimitError(ctx context.Context) error {
	if errors.Is(context.Cause(ctx), errIdleTimeout) {
		return fmt.Errorf("⛔ Session ended: idle timeout reached")
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("⛔ Session ended: maximum session duration reached")
	}
	return nil
}

func Connect(db *gorm.DB, user models.User, access models.DBAccessRight) error {
	return ConnectContext(context.Background(), db, user, access)
}
func ConnectContext(ctx context.Context, db *gorm.DB, user models.User, access models.DBAccessRight) (resultErr error) {
	policy, err := recording.LoadLivePolicy()
	if err != nil {
		return err
	}
	defer policy.Close()
	if policy != nil && !config.Get().TTYRec.Enabled {
		return errors.New("encrypted recording policy requires recording to be enabled")
	}
	protocol := access.Protocol
	if protocol == "postgres" {
		protocol = "postgresql"
	}
	ctx, span := telemetry.Start(ctx, "dbbroker.connect", telemetry.Component("dbbroker"), telemetry.Protocol(protocol))
	defer func() {
		if resultErr != nil {
			span.Failure()
		} else {
			span.Success()
		}
		span.End()
	}()

	if !config.Get().Database.Enabled {
		return fmt.Errorf("database access is disabled")
	}
	runCtx := ctx
	if d := config.Get().Session.MaxSessionDuration; d > 0 {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(runCtx, time.Duration(d))
		defer cancel()
	}
	if idle := time.Duration(config.Get().Session.IdleTimeout); idle > 0 {
		var cancel context.CancelCauseFunc
		runCtx, cancel = context.WithCancelCause(runCtx)
		defer cancel(nil)
		watch := sessionlimit.StartWith(idle, 0, func() { cancel(errIdleTimeout) })
		defer watch.Stop()
		runCtx = dbsandbox.WithActivity(runCtx, watch.Touch)
	}

	clientBin := validation.DBProtocolClient(access.Protocol)
	if clientBin == "" {
		return fmt.Errorf("unsupported database protocol: %s", access.Protocol)
	}
	if access.Protocol == "redis" {
		database, err := validation.NormalizeRedisDatabase(access.Database)
		if err != nil {
			return fmt.Errorf("invalid Redis database %q: %w", access.Database, err)
		}
		access.Database = database
	}

	if access.Protocol != "redis" && !validation.IsValidDatabaseName(access.Database) {
		return fmt.Errorf("invalid database name %q", access.Database)
	}

	clientArgs := buildClientArgs(access)
	sandbox, cleanup, err := sandboxCommand(runCtx, access.Host, access.Port, clientBin, clientArgs, brokerEnv(access))
	if err != nil {
		return err
	}
	defer cleanup()
	fmt.Print(connectionMessage(user, access))

	if !config.Get().TTYRec.Enabled {
		cmd := sandbox
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		err := cmd.Run()
		if limitErr := sessionLimitError(runCtx); limitErr != nil {
			return limitErr
		}
		if err != nil {
			return fmt.Errorf("db client execution error: %v", err)
		}
		updateLastConnection(db, access)
		return nil
	}

	timestamp := time.Now().Format("2006-01-02_15-04-05")
	sessionID := os.Getenv("GOB_SESSION_ID")
	if sessionID == "" {
		sessionID = uuid.NewString()
	}
	safeUser := strings.ReplaceAll(user.Username, "/", "_")
	safeUser = strings.ReplaceAll(safeUser, "..", "_")
	safeDBUser := strings.ReplaceAll(access.Username, "/", "_")
	safeDBUser = strings.ReplaceAll(safeDBUser, "..", "_")
	if safeDBUser == "" {
		safeDBUser = "unknown"
	}
	safeHost := strings.ReplaceAll(access.Host, "/", "_")
	safeHost = strings.ReplaceAll(safeHost, "..", "_")
	safeDatabase := strings.ReplaceAll(access.Database, "/", "_")
	safeDatabase = strings.ReplaceAll(safeDatabase, "..", "_")
	// ttyrec runs as root. Pin its private spool through an open directory descriptor.
	dbSpool, err := recording.NewDBSpool(config.Get().Paths.TtyrecDir)
	if err != nil {
		return err
	}
	defer dbSpool.Close()
	spool := dbSpool.WorkPath
	dir := spool + string(os.PathSeparator)

	filenameSuffix := ""
	if access.Protocol != "" {
		filenameSuffix = "_" + access.Protocol
	}
	if safeDatabase != "" {
		filenameSuffix += "_" + safeDatabase
	}
	if sessionID != "" {
		filenameSuffix += "_sid-" + sessionID
	}
	ttyrecFile := fmt.Sprintf("%s%s.%s:%d_%s%s.ttyrec", dir, safeDBUser, safeHost, access.Port, timestamp, filenameSuffix)
	recordingName := filepath.Base(ttyrecFile) + ".gz"
	if policy != nil {
		recordingName = filepath.Base(ttyrecFile) + ".gobrec"
	}
	published := false
	retainSpool := false
	var lock *os.File
	defer func() {
		defer func() {
			if lock != nil {
				_ = lock.Close()
			}
		}()
		if retainSpool {
			slog.Error("db_recording_retained", "spool", dbSpool.Path, "user", user.Username, "target", access.Host)
			return
		}
		if !published {
			if st, err := os.Stat(ttyrecFile); err == nil && st.Size() > 0 {
				// The root-owned 0700 spool stays outside the jail and the
				// shared archive. Keep both the raw and compressed copies
				// so an administrator can recover after an archive failure.
				slog.Error("db_recording_retained", "spool", dbSpool.Path, "user", user.Username, "target", access.Host)
				return
			}
		}
		if err := os.RemoveAll(dbSpool.Path); err != nil {
			slog.Warn("db_recording_cleanup_failed", "spool", spool, "error", err)
		}
	}()

	lock, err = recording.PrepareCapture(spool, filepath.Join(safeUser, safeHost, recordingName), ttyrecFile, policy != nil)
	if err != nil {
		return fmt.Errorf("prepare DB recording: %w", err)
	}

	tmpGz, err := os.CreateTemp(dir, "*.gz.tmp")
	if err != nil {
		return fmt.Errorf("error creating temp gzip file: %w", err)
	}
	if err = tmpGz.Chmod(0640); err != nil {
		_ = tmpGz.Close()
		return fmt.Errorf("setting recording permissions: %w", err)
	}
	defer func() { _ = tmpGz.Close() }()
	tmpGzPath := tmpGz.Name()
	gzipWriter, err := recording.NewCaptureWriter(tmpGz, policy, archive.Provenance{SessionID: sessionID, BastionID: config.InstanceID(), Protocol: protocol, Account: user.Username, Target: access.Host, StartedAt: time.Now().UTC()})
	if err != nil {
		return err
	}
	defer gzipWriter.Abort()

	cmdDone := make(chan struct{})
	abortCapture := make(chan struct{})
	done := make(chan error, 1)
	recordingCtx, stopRecording := context.WithCancel(runCtx)
	defer stopRecording()

	ttyrecArgs := append([]string{"-f", ttyrecFile, "--", sandbox.Path}, sandbox.Args[1:]...)
	cmd := exec.CommandContext(recordingCtx, "ttyrec", ttyrecArgs...)
	cmd.Env = sandbox.Env
	cmd.ExtraFiles = sandbox.ExtraFiles
	cmd.SysProcAttr = sandbox.SysProcAttr
	completion, err := recording.ConfigureRecorder(cmd, lock)
	if err != nil {
		return fmt.Errorf("configure DB recorder: %w", err)
	}
	defer completion.Close()
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	go func() {
		done <- recording.StreamRaw(ttyrecFile, gzipWriter, cmdDone, abortCapture, stopRecording)
	}()

	cmdErr := cmd.Run()
	completionErr := completion.Wait(recording.RecorderExitTimeout)
	if completionErr != nil {
		retainSpool = true
		close(abortCapture)
	}
	close(cmdDone)
	gzipErr := <-done
	if completionErr != nil {
		return fmt.Errorf("DB recorder did not finish cleanly: %w", completionErr)
	}
	if gzipErr != nil {
		return fmt.Errorf("error compressing ttyrec output: %w", gzipErr)
	}
	if err := gzipWriter.CloseAfterRecorder(cmdErr, runCtx.Err()); err != nil {
		return fmt.Errorf("close compressed recording: %w", err)
	}
	if err := tmpGz.Sync(); err != nil {
		return fmt.Errorf("sync recording: %w", err)
	}
	if err := tmpGz.Close(); err != nil {
		return fmt.Errorf("close recording: %w", err)
	}

	if err := publishRecording(tmpGzPath, filepath.Join(safeUser, safeHost, recordingName)); err != nil {
		return fmt.Errorf("publish DB recording: %w", err)
	}
	published = true

	if limitErr := sessionLimitError(runCtx); limitErr != nil {
		return limitErr
	}
	if cmdErr != nil {
		switch cmdErr.Error() {
		case "exit status 100", "exit status 130", "signal: interrupt":
			return nil
		}
		return fmt.Errorf("DB client session failed: %w", cmdErr)
	}

	updateLastConnection(db, access)
	return nil
}

func updateLastConnection(db *gorm.DB, access models.DBAccessRight) {
	if db == nil {
		return
	}

	now := time.Now()
	switch {
	case strings.HasPrefix(access.Source, "account-"), access.Source == "admin-override":
		_ = db.Model(&models.SelfDBAccess{}).Where("id = ?", access.ID).Update("last_connection", now).Error
	case strings.HasPrefix(access.Source, "group-"):
		_ = db.Model(&models.GroupDBAccess{}).Where("id = ?", access.ID).Update("last_connection", now).Error
	}
}

func connectionMessage(user models.User, access models.DBAccessRight) string {
	dbFrom := system.ClientIPFromEnv()
	hostname, _ := os.Hostname()
	loginHostname := user.Username + "@" + hostname

	target := access.Host
	if access.Username != "" {
		target = access.Username + "@" + target
	}
	if access.Port > 0 {
		target = fmt.Sprintf("%s:%d", target, access.Port)
	}
	if access.Database != "" {
		target += "/" + access.Database
	}
	if access.Protocol != "" {
		target += " (" + access.Protocol + ")"
	}
	message := fmt.Sprintf("⚡ %s → %s → %s ...\n\n",
		utils.FgBlueB(dbFrom),
		loginHostname,
		utils.FgYellow(target),
	)
	if access.Source != "" {
		message += fmt.Sprintf("Authenticating ...\n- %s\n", utils.BgGreenB(access.Source))
	}
	message += "Target TLS: verification required\nConnecting ...\n"
	return message + "\n"
}

// ResolveTarget finds a matching DBAccessRight for the given target.
// Supports: host, user@host, host:port, host:port:protocol, alias
// Flags: --mysql, --pg, --redis, --dbname <name>
// ErrNoAccess matches resolution failures decided by the access policy, as
// opposed to failures to read it.
var ErrNoAccess = errors.New("no usable database access")

type noAccessError struct{ error }

func (noAccessError) Is(target error) bool { return target == ErrNoAccess }

func noAccess(format string, args ...any) error {
	return noAccessError{fmt.Errorf(format, args...)}
}

// Disambiguates when multiple matches exist.
func ResolveTarget(db *gorm.DB, user models.User, target string, extraArgs ...string) (models.DBAccessRight, error) {
	access, _, err := ResolveTargetDetailed(db, user, target, extraArgs...)
	return access, err
}

func ResolveTargetDetailed(db *gorm.DB, user models.User, target string, extraArgs ...string) (models.DBAccessRight, ResolutionDetails, error) {
	details := ResolutionDetails{RequestedTarget: target}
	details.RequestedUser, details.RequestedHost, details.RequestedPort, details.RequestedProtocol, details.RequestedDatabase = parseDBTarget(target, extraArgs)

	if shouldResolveDBAliasFirst(target) {
		alias, err := resolveDBAlias(db, user, target)
		if err != nil {
			return models.DBAccessRight{}, details, err
		}
		if alias.ID != uuid.Nil {
			details.AliasResolved = true
			details.AliasName = target
			details.AliasHost = alias.Host
			details.AliasPort = alias.Port
			details.AliasProtocol = alias.Protocol
			target = alias.Host
			if alias.Port > 0 {
				target = net.JoinHostPort(validation.UnbracketHost(target), strconv.FormatInt(alias.Port, 10))
			}
			if alias.Protocol != "" {
				target = target + ":" + alias.Protocol
			}
		}
	}

	dbUser, host, port, protocol, database := parseDBTarget(target, extraArgs)

	// If no host parsed, try alias resolution
	if host == "" {
		alias, err := resolveDBAlias(db, user, target)
		if err != nil {
			return models.DBAccessRight{}, details, err
		}
		if alias.ID != uuid.Nil {
			details.AliasResolved = true
			details.AliasName = target
			details.AliasHost = alias.Host
			details.AliasPort = alias.Port
			details.AliasProtocol = alias.Protocol
			host = validation.UnbracketHost(alias.Host)
			port = alias.Port
			protocol = alias.Protocol
		}
	}

	if host == "" {
		return models.DBAccessRight{}, details, noAccess("no database access found for '%s'", target)
	}

	accesses, err := dbAccessFilter(db, user, host, port, protocol)
	if err != nil {
		return models.DBAccessRight{}, details, err
	}
	if len(accesses) == 0 {
		return models.DBAccessRight{}, details, noAccess("no database access found for '%s'", target)
	}

	// Filter by database name if specified
	if database != "" {
		var filtered []models.DBAccessRight
		for _, a := range accesses {
			if a.Database == database {
				filtered = append(filtered, a)
			}
		}
		if len(filtered) == 0 {
			return models.DBAccessRight{}, details, noAccess("no database '%s' found on '%s'", database, target)
		}
		accesses = filtered
	}

	// Filter by username if specified (user@host format)
	if dbUser != "" {
		var filtered []models.DBAccessRight
		for _, a := range accesses {
			if strings.EqualFold(a.Username, dbUser) {
				filtered = append(filtered, a)
			}
		}
		if len(filtered) == 0 {
			return models.DBAccessRight{}, details, noAccess("no database access with user '%s' on '%s'", dbUser, target)
		}
		accesses = filtered
	}

	if len(accesses) == 1 {
		details.EffectiveUser = accesses[0].Username
		details.EffectiveHost = accesses[0].Host
		details.EffectivePort = accesses[0].Port
		details.EffectiveProtocol = accesses[0].Protocol
		details.EffectiveDatabase = accesses[0].Database
		details.AccessSource = accesses[0].Source
		return accesses[0], details, nil
	}

	// Multiple matches remain — disambiguate
	return models.DBAccessRight{}, details, noAccessError{disambiguateDBAccess(target, accesses, protocol, dbUser, database)}
}

func shouldResolveDBAliasFirst(target string) bool {
	target = strings.TrimSpace(target)
	if target == "" {
		return false
	}
	return !strings.ContainsAny(target, "@:")
}

// disambiguateDBAccess returns a helpful error when multiple DB accesses match.
func disambiguateDBAccess(target string, accesses []models.DBAccessRight, protocol, dbUser, database string) error {
	// Check: multiple protocols?
	if protocol == "" {
		seen := make(map[string]bool)
		var protocols []string
		for _, a := range accesses {
			if !seen[a.Protocol] {
				seen[a.Protocol] = true
				protocols = append(protocols, a.Protocol)
			}
		}
		if len(protocols) > 1 {
			var hints []string
			for _, p := range protocols {
				hints = append(hints, fmt.Sprintf("  bastion --db %s --%s", target, protoFlag(p)))
			}
			return fmt.Errorf("multiple database types found for '%s', please specify one:\n%s",
				target, strings.Join(hints, "\n"))
		}
	}

	// Check: multiple users?
	if dbUser == "" {
		seen := make(map[string]bool)
		var users []string
		for _, a := range accesses {
			if !seen[a.Username] {
				seen[a.Username] = true
				users = append(users, a.Username)
			}
		}
		if len(users) > 1 {
			var hints []string
			for _, u := range users {
				hints = append(hints, fmt.Sprintf("  bastion --db %s@%s", u, target))
			}
			return fmt.Errorf("multiple database users found for '%s', please specify one:\n%s",
				target, strings.Join(hints, "\n"))
		}
	}

	// Check: multiple database names?
	if database == "" {
		seen := make(map[string]bool)
		var dbs []string
		for _, a := range accesses {
			if a.Database != "" && !seen[a.Database] {
				seen[a.Database] = true
				dbs = append(dbs, a.Database)
			}
		}
		if len(dbs) > 1 {
			var hints []string
			for _, d := range dbs {
				hints = append(hints, fmt.Sprintf("  bastion --db %s --dbname %s", target, d))
			}
			return fmt.Errorf("multiple databases found on '%s', please specify one:\n%s",
				target, strings.Join(hints, "\n"))
		}
	}

	return fmt.Errorf("multiple matching database accesses found for '%s' (this should not happen)", target)
}

// protoFlag returns the CLI flag name for a protocol.
func protoFlag(p string) string {
	switch p {
	case "mysql":
		return "mysql"
	case "postgres":
		return "pg"
	case "redis":
		return "redis"
	default:
		return p
	}
}

// parseDBTarget parses a target string into user, host, port, protocol.
// Formats: "host", "user@host", "host:port", "host:port:protocol", "user@host:port:protocol"
// Also supports --dbname, --mysql, --pg, --redis flags in args.
// RequestedHost returns the host part of a client-supplied database target.
func RequestedHost(target string) string {
	_, host, _, _, _ := parseDBTarget(target, nil)
	return host
}

func parseDBTarget(target string, args []string) (dbUser, host string, port int64, protocol, database string) {
	// Check for flags in args
	for i, a := range args {
		switch {
		case a == "--mysql":
			protocol = "mysql"
		case a == "--pg" || a == "--postgres":
			protocol = "postgres"
		case a == "--redis":
			protocol = "redis"
		case (a == "--dbname" || a == "--db") && i+1 < len(args):
			database = args[i+1]
		case strings.HasPrefix(a, "--dbname="):
			database = strings.TrimPrefix(a, "--dbname=")
		case strings.HasPrefix(a, "--db="):
			database = strings.TrimPrefix(a, "--db=")
		}
	}

	// Parse user@host:port:protocol
	connectStr := target
	if idx := strings.Index(target, "@"); idx >= 0 {
		dbUser = target[:idx]
		connectStr = target[idx+1:]
	}

	// A bare IPv6 literal has no attached port or protocol. Those suffixes
	// require brackets, e.g. [2001:db8::1]:5432:postgres.
	if net.ParseIP(connectStr) != nil {
		host = connectStr
		return
	}
	var parts []string
	if strings.HasPrefix(connectStr, "[") {
		end := strings.Index(connectStr, "]")
		if end < 0 {
			return
		}
		host = connectStr[1:end]
		suffix := connectStr[end+1:]
		if suffix == "" {
			return
		}
		if !strings.HasPrefix(suffix, ":") {
			host = ""
			return
		}
		parts = append([]string{host}, strings.Split(suffix[1:], ":")...)
	} else {
		parts = strings.Split(connectStr, ":")
	}
	if len(parts) >= 1 {
		host = parts[0]
	}
	if len(parts) >= 2 {
		if p, err := strconv.ParseInt(parts[1], 10, 64); err == nil {
			port = p
		}
	}
	if len(parts) >= 3 {
		protocol = parts[2]
	}
	return
}

// resolveDBAlias resolves a database alias (personal first, then group).
func resolveDBAlias(db *gorm.DB, user models.User, target string) (models.DatabaseAlias, error) {
	var alias models.DatabaseAlias

	// Tier 1: personal alias
	if err := db.Where("LOWER(resolve_from) = ? AND user_id = ? AND deleted_at IS NULL",
		strings.ToLower(target), user.ID).First(&alias).Error; err == nil {
		return alias, nil
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		return models.DatabaseAlias{}, fmt.Errorf("read personal database alias: %w", err)
	}

	// Tier 2: group aliases
	var userGroupIDs []uuid.UUID
	if err := db.Model(&models.UserGroup{}).Scopes(models.ActiveGroup).Where("user_id = ?", user.ID).Pluck("group_id", &userGroupIDs).Error; err != nil {
		return models.DatabaseAlias{}, fmt.Errorf("read database alias groups: %w", err)
	}
	if len(userGroupIDs) > 0 {
		var aliases []models.DatabaseAlias
		if err := db.Scopes(models.ActiveGroup).Preload("Group").Where("group_id IN (?) AND deleted_at IS NULL",
			userGroupIDs).Find(&aliases).Error; err != nil {
			return models.DatabaseAlias{}, err
		}

		var explicitMatches []models.DatabaseAlias
		var exactMatches []models.DatabaseAlias
		for _, candidate := range aliases {
			if candidate.Group != nil && strings.EqualFold(candidate.Group.Name+"-"+candidate.ResolveFrom, target) {
				explicitMatches = append(explicitMatches, candidate)
			}
			if strings.EqualFold(candidate.ResolveFrom, target) {
				exactMatches = append(exactMatches, candidate)
			}
		}
		if len(explicitMatches) == 1 {
			return explicitMatches[0], nil
		}
		if len(exactMatches) == 1 {
			return exactMatches[0], nil
		}
		if len(explicitMatches) > 1 || len(exactMatches) > 1 {
			var groups []string
			candidates := exactMatches
			if len(explicitMatches) > 1 {
				candidates = explicitMatches
			}
			for _, a := range candidates {
				if a.Group != nil {
					groups = append(groups, a.Group.Name)
				}
			}
			sort.Strings(groups)
			return models.DatabaseAlias{}, noAccess("database alias '%s' is ambiguous across groups: %s; use <group>-%s", target, strings.Join(groups, ", "), target)
		}
	}

	return models.DatabaseAlias{}, nil
}

// dbAccessFilter resolves database access rights following the SSH priority scoring system.
func dbAccessFilter(db *gorm.DB, user models.User, host string, port int64, protocol string) ([]models.DBAccessRight, error) {
	now := time.Now()
	var candidates []dbCandidate

	// Step 1: Self accesses
	var selfAccesses []models.SelfDBAccess
	if err := db.Where(
		"user_id = ? AND (port = ? OR ? = 0) AND (host IN ? OR ? = '') AND (expires_at IS NULL OR expires_at > ?)",
		user.ID, port, port, validation.HostReferences(host), host, now,
	).Find(&selfAccesses).Error; err != nil {
		return nil, fmt.Errorf("error retrieving self db accesses: %w", err)
	}
	for _, a := range selfAccesses {
		if protocol != "" && a.Protocol != protocol {
			continue
		}
		score := scoreDBSelfWildcard
		if validation.UnbracketHost(a.Host) == validation.UnbracketHost(host) && (port == 0 || a.Port == port) {
			score = scoreDBSelfExact
		}
		access, err := buildSelfDBAccessRight("account-"+user.Username, a)
		if err != nil {
			return nil, fmt.Errorf("decrypt personal database credentials: %w", err)
		}
		candidates = append(candidates, dbCandidate{
			access:  access,
			score:   score,
			expired: a.ExpiresAt != nil && a.ExpiresAt.Before(now),
		})
	}

	// Step 2: Group accesses
	var userGroups []models.UserGroup
	if err := db.Scopes(models.ActiveGroup).Where("user_id = ?", user.ID).Find(&userGroups).Error; err != nil {
		return nil, fmt.Errorf("error retrieving user groups: %w", err)
	}
	if len(userGroups) > 0 {
		var groupIDs, guestGroupIDs []uuid.UUID
		for _, ug := range userGroups {
			if ug.Role == models.GroupRoleGuest {
				guestGroupIDs = append(guestGroupIDs, ug.GroupID)
			} else {
				groupIDs = append(groupIDs, ug.GroupID)
			}
		}
		var groupAccesses []models.GroupDBAccess
		if len(groupIDs) > 0 {
			if err := db.Where(
				"group_id IN (?) AND (port = ? OR ? = 0) AND (host IN ? OR ? = '') AND (expires_at IS NULL OR expires_at > ?)",
				groupIDs, port, port, validation.HostReferences(host), host, now,
			).Find(&groupAccesses).Error; err != nil {
				return nil, fmt.Errorf("error retrieving group db accesses: %w", err)
			}
		}
		for _, a := range groupAccesses {
			if protocol != "" && a.Protocol != protocol {
				continue
			}
			score := scoreDBGroupWildcard
			if validation.UnbracketHost(a.Host) == validation.UnbracketHost(host) && (port == 0 || a.Port == port) {
				score = scoreDBGroupExact
			}
			grpAccess, err := buildGroupDBAccessRight(db, a)
			if err != nil {
				return nil, fmt.Errorf("error resolving group db access: %w", err)
			}
			candidates = append(candidates, dbCandidate{
				access:  grpAccess,
				score:   score,
				expired: a.ExpiresAt != nil && a.ExpiresAt.Before(now),
			})
		}

		// Guests never inherit the group's broad database accesses. They only
		// receive grants explicitly assigned to them.
		if len(guestGroupIDs) > 0 {
			var grants []models.GroupGuestDBAccess
			if err := db.Where(
				"user_id = ? AND group_id IN (?) AND (port = ? OR ? = 0) AND (host IN ? OR ? = '') AND (expires_at IS NULL OR expires_at > ?)",
				user.ID, guestGroupIDs, port, port, validation.HostReferences(host), host, now,
			).Scopes(models.ActiveGroup).Preload("Group").Find(&grants).Error; err != nil {
				return nil, fmt.Errorf("error retrieving guest db accesses: %w", err)
			}
			for _, grant := range grants {
				if protocol != "" && grant.Protocol != protocol {
					continue
				}
				access, err := buildGuestDBAccessRight(grant)
				if err != nil {
					return nil, fmt.Errorf("decrypt guest database credentials: %w", err)
				}
				score := scoreDBGroupWildcard
				if validation.UnbracketHost(grant.Host) == validation.UnbracketHost(host) && (port == 0 || grant.Port == port) {
					score = scoreDBGroupExact
				}
				candidates = append(candidates, dbCandidate{access: access, score: score})
			}
		}
	}

	// Step 3: Admin override
	if len(candidates) == 0 && user.IsAdmin() {
		var allSelf []models.SelfDBAccess
		if err := db.Where("(host IN ? OR ? = '') AND (port = ? OR ? = 0) AND (expires_at IS NULL OR expires_at > ?)",
			validation.HostReferences(host), host, port, port, now).Find(&allSelf).Error; err != nil {
			return nil, fmt.Errorf("error retrieving admin db accesses: %w", err)
		}
		for _, a := range allSelf {
			if protocol != "" && a.Protocol != protocol {
				continue
			}
			access, err := buildSelfDBAccessRight("admin-override", a)
			if err != nil {
				return nil, fmt.Errorf("decrypt admin database credentials: %w", err)
			}
			candidates = append(candidates, dbCandidate{
				access:  access,
				score:   scoreDBAdminOverride,
				expired: a.ExpiresAt != nil && a.ExpiresAt.Before(now),
			})
		}
	}

	// Step 4: Sort by priority (highest first)
	sort.SliceStable(candidates, func(i, j int) bool {
		return candidates[i].score > candidates[j].score
	})

	// Step 5: Filter expired and check IP allowlist
	var results []models.DBAccessRight
	for _, c := range candidates {
		if c.expired {
			continue
		}
		if c.access.AllowedFrom != "" {
			clientIP := system.ClientIPFromEnv()
			if !ipAllowed(clientIP, c.access.AllowedFrom) {
				continue
			}
		}
		results = append(results, c.access)
	}

	return results, nil
}

func buildSelfDBAccessRight(source string, a models.SelfDBAccess) (models.DBAccessRight, error) {
	password := ""
	if a.Password != "" {
		var err error
		password, err = cryptokey.DecryptOrPassThrough(a.Password)
		if err != nil {
			return models.DBAccessRight{}, err
		}
	}
	return models.DBAccessRight{
		ID:          a.ID,
		Source:      source,
		Host:        validation.UnbracketHost(a.Host),
		Port:        a.Port,
		Protocol:    a.Protocol,
		Username:    a.Username,
		Password:    password,
		Database:    a.Database,
		AllowedFrom: a.AllowedFrom,
	}, nil
}

func buildGroupDBAccessRight(db *gorm.DB, a models.GroupDBAccess) (models.DBAccessRight, error) {
	password := ""
	if a.Password != "" {
		var err error
		password, err = cryptokey.DecryptOrPassThrough(a.Password)
		if err != nil {
			return models.DBAccessRight{}, err
		}
	}
	var group models.Group
	if err := db.Where("id = ?", a.GroupID).First(&group).Error; err != nil {
		// A missing group must not silently bypass MFA or lose the source name.
		return models.DBAccessRight{}, fmt.Errorf("group %v not found: %w", a.GroupID, err)
	}
	return models.DBAccessRight{
		ID:          a.ID,
		Source:      "group-" + group.Name,
		Host:        validation.UnbracketHost(a.Host),
		Port:        a.Port,
		Protocol:    a.Protocol,
		Username:    a.Username,
		Password:    password,
		Database:    a.Database,
		AllowedFrom: a.AllowedFrom,
		MFARequired: group.MFARequired,
	}, nil
}

func buildGuestDBAccessRight(a models.GroupGuestDBAccess) (models.DBAccessRight, error) {
	if a.Group.ID == uuid.Nil || a.Group.DeletedAt.Valid {
		return models.DBAccessRight{}, noAccess("guest database access group is no longer available")
	}
	password, err := cryptokey.DecryptOrPassThrough(a.Password)
	if err != nil {
		return models.DBAccessRight{}, err
	}
	return models.DBAccessRight{
		ID: a.ID, Source: "guest-group-" + a.Group.Name, Host: validation.UnbracketHost(a.Host),
		Port: a.Port, Protocol: a.Protocol, Username: a.Username,
		Password: password, Database: a.Database, AllowedFrom: a.AllowedFrom,
		MFARequired: a.Group.MFARequired,
	}, nil
}

// buildClientArgs constructs the command-line arguments for the database client.
// The password is never passed via argv. Only the privileged broker receives
// it; native clients receive no password, password file or authentication hash.
func buildClientArgs(access models.DBAccessRight) []string {
	var args []string

	switch access.Protocol {
	case "mysql":
		args = append(args,
			"-h", validation.UnbracketHost(access.Host),
			"-P", strconv.FormatInt(access.Port, 10),
			"-u", access.Username,
			"--protocol=tcp",
		)
		if access.Database != "" {
			args = append(args, "--database="+access.Database)
		}

	case "postgres":
		args = append(args,
			"-h", validation.UnbracketHost(access.Host),
			"-p", strconv.FormatInt(access.Port, 10),
			"-U", access.Username,
		)
		if access.Database != "" {
			args = append(args, "-d", access.Database)
		}

	case "redis":
		args = append(args,
			"-h", validation.UnbracketHost(access.Host),
			"-p", strconv.FormatInt(access.Port, 10),
		)
		if access.Username != "" {
			args = append(args, "--user", access.Username)
		}
		if access.Database != "" {
			args = append(args, "-n", access.Database)
		}
	}

	return args
}

// brokerEnv encodes credentials for the in-process, privileged sandbox broker.
// These values are stripped before encoding the worker specification and are
// never installed in the native client's environment or on disk.
func brokerEnv(access models.DBAccessRight) []string {
	if access.Password == "" {
		return nil
	}
	switch access.Protocol {
	case "mysql":
		return []string{"MYSQL_PWD=" + access.Password}
	case "postgres":
		return []string{"PGPASSWORD=" + access.Password}
	case "redis":
		return []string{"REDISCLI_AUTH=" + access.Password}
	default:
		return nil
	}
}

func ipAllowed(clientIP string, allowedFrom string) bool {
	if allowedFrom == "" {
		return true
	}
	parsedClient := net.ParseIP(clientIP)
	if parsedClient == nil {
		return false
	}
	for _, cidrStr := range strings.Split(allowedFrom, ",") {
		cidrStr = strings.TrimSpace(cidrStr)
		if cidrStr == "" {
			continue
		}
		_, cidr, err := net.ParseCIDR(cidrStr)
		if err != nil {
			continue
		}
		if cidr.Contains(parsedClient) {
			return true
		}
	}
	return false
}

// os.Root confines every path resolution, including hostile symlinks, to the
// configured recording tree. Exclusive creation prevents replacing other files.
func publishRecording(source, relative string) error {
	owner := os.Geteuid()
	if owner == 0 {
		return recording.PublishAccount(config.Get().Paths.TtyrecDir, source, relative)
	}
	return recording.Publish(config.Get().Paths.TtyrecDir, source, relative, owner)
}
