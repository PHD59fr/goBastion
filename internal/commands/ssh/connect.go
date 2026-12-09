package ssh

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"goBastion/internal/config"
	"goBastion/internal/mfa"
	"goBastion/internal/models"
	"goBastion/internal/utils"
	"goBastion/internal/utils/commandline"
	"goBastion/internal/utils/cryptokey"
	"goBastion/internal/utils/sftpProxy"
	"goBastion/internal/utils/sshConnector"
	"goBastion/internal/utils/system"
	"goBastion/internal/utils/tcpProxy"
	"goBastion/internal/utils/transfer"
	"goBastion/internal/utils/validation"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// Access selection priority scores. Higher score = higher priority.
// The order enforces: self-exact > group-exact > self-wildcard > group-wildcard > admin-override.
const (
	scoreAdminOverride = 0
	scoreGroupWildcard = 1
	scoreSelfWildcard  = 2
	scoreGroupExact    = 3
	scoreSelfExact     = 4
)

type reportedError struct{ err error }

func (e reportedError) Error() string { return e.err.Error() }
func (e reportedError) Unwrap() error { return e.err }

// Reported marks an error whose user-facing message was already written.
func Reported(err error) error {
	if err == nil {
		return nil
	}
	return reportedError{err: err}
}

// IsReported reports whether err was already presented to the user.
func IsReported(err error) bool {
	var target reportedError
	return errors.As(err, &target)
}

func isHostKeyVerificationError(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "host key verification failed") || strings.Contains(msg, "remote host identification has changed")
}

// accessCandidate holds a candidate access entry and its selection score.
type accessCandidate struct {
	selfAccess  *models.SelfAccess
	groupAccess *models.GroupAccess
	score       int
	reason      string
}

type sshLogTarget struct {
	user string
	host string
	port string
}

func buildSSHLogger(base slog.Logger, sessionUser, sshFrom, protocol string, requested, effective sshLogTarget, jumpChain string) *slog.Logger {
	log := base.With(
		slog.String("user", sessionUser),
		slog.String("from", sshFrom),
		slog.String("requested_target_user", requested.user),
		slog.String("requested_target_host", requested.host),
		slog.String("requested_target_port", requested.port),
		slog.String("target_user", effective.user),
		slog.String("target_host", effective.host),
		slog.String("target_port", effective.port),
	)
	if protocol != "" {
		log = log.With(slog.String("protocol", protocol))
	}
	if jumpChain != "" {
		log = log.With(slog.String("jump_chain", jumpChain))
	}
	return log
}

// Connect resolves the target and establishes an SSH connection through the bastion.
func Connect(db *gorm.DB, user models.User, logger slog.Logger, params string) error {
	// Extract --via forwarding hops before parsing the main target.
	cleanParams, hops, err := extractForwardHops(params)
	if err != nil {
		return fmt.Errorf("invalid --via hop: %w", err)
	}

	sshUser, sshHost, sshPort, remoteCmd, err := parseSSHCommand(cleanParams)
	if err != nil {
		return fmt.Errorf("invalid SSH command: %w", err)
	}

	sshFrom := system.ClientIPFromEnv()
	hostname, _ := os.Hostname()
	protocol, remoteCmd, err := transfer.Prepare(remoteCmd)
	if err != nil {
		return fmt.Errorf("invalid transfer command: %w", err)
	}
	requestedTarget := sshLogTarget{user: sshUser, host: sshHost, port: sshPort}
	effectiveTarget := requestedTarget

	// ssh.enabled gates interactive SSH sessions only; SCP/RSync have their
	// own feature toggles below and SFTP is handled via a separate path.
	if protocol == "ssh" && !config.Get().SSH.Enabled {
		return fmt.Errorf("outgoing SSH connections are disabled; use SFTP or SCP instead")
	}

	// Protocol feature gates.
	switch protocol {
	case "sftp":
		if !config.Get().SFTP.Enabled {
			return fmt.Errorf("SFTP transfers are disabled")
		}
	case "scpupload", "scpdownload":
		if !config.Get().SCP.Enabled {
			return fmt.Errorf("⛔ SCP transfers are disabled")
		}
	case "rsync":
		if !config.Get().RSync.Enabled {
			return fmt.Errorf("⛔ Rsync transfers are disabled")
		}
	}

	jumpChain := formatHopChain(hops)
	log := buildSSHLogger(logger, user.Username, sshFrom, protocol, requestedTarget, effectiveTarget, jumpChain)

	log.Info("ssh_connect_requested")

	forcedHost, err := resolveForcedHost(db, user, sshHost)
	if err != nil {
		log.Error("alias_resolved", slog.String("error", err.Error()))
		return validation.WrapDBError(err, "error searching host")
	}

	if forcedHost.Host != "" {
		log.Info("alias_resolved", slog.String("alias", sshHost), slog.String("to", forcedHost.Host))
		sshHost = validation.UnbracketHost(forcedHost.Host)
		effectiveTarget.host = sshHost
		log = buildSSHLogger(logger, user.Username, sshFrom, protocol, requestedTarget, effectiveTarget, jumpChain)
	}

	if sshUser == "" {
		portInt, err := strconv.ParseInt(sshPort, 10, 64)
		if err != nil {
			return fmt.Errorf("invalid ssh port: %w", err)
		}

		resolved, ok := inferSSHUsername(db, user, sshHost, portInt)
		if !ok {
			return fmt.Errorf(
				"no SSH username could be resolved for %s:%s — specify one explicitly (e.g. user@%s)",
				sshHost, sshPort, sshHost,
			)
		}
		sshUser = resolved
		effectiveTarget.user = sshUser
		log = buildSSHLogger(logger, user.Username, sshFrom, protocol, requestedTarget, effectiveTarget, jumpChain)
	}

	// Connection policy: block target username "root" when the policy is on.
	if config.Get().DenyRootTarget.Enabled && sshUser == "root" {
		return fmt.Errorf("⛔ Connections to the 'root' target are not allowed")
	}

	loginHostname := user.Username + "@" + hostname
	// Show host:port if target username not provided; otherwise show user@host:port
	target := net.JoinHostPort(sshHost, sshPort)
	if sshUser != "" {
		target = sshUser + "@" + net.JoinHostPort(sshHost, sshPort)
	}
	_, _ = fmt.Fprintf(protocolOutput(protocol), "⚡ %s → %s → %s ...\n\n", utils.FgBlueB(sshFrom), loginHostname, utils.FgYellow(target))

	accesses, err := accessFilter(db, user, sshUser, sshHost, sshPort, protocol)
	if err != nil {
		log.Warn("ssh_connect", slog.String("reason", "access_denied"), slog.String("error", err.Error()))
		return fmt.Errorf("access filter failed: %w", err)
	}
	describeCurrentSession(db, sshHost, sshPort)
	grant := grantRequest{username: sshUser, host: sshHost, port: accessPort(sshPort), protocol: protocol}
	ctx, stopWatch := watchAccess(db, log, func(ctx context.Context) error {
		return accessGranted(db.WithContext(ctx), user, grant)
	})
	defer stopWatch()
	err = connectWithKeys(db, user, log, accesses, remoteCmd, formatJumpHosts(hops), effectiveTarget, func(db *gorm.DB, user models.User, access models.AccessRight) error {
		if revoked(ctx) {
			return Reported(errAccessRevoked)
		}
		err := sshConnector.SshConnectionContext(ctx, db, user, access)
		if revoked(ctx) {
			return Reported(errAccessRevoked)
		}
		return err
	})
	if revoked(ctx) {
		return Reported(errAccessRevoked)
	}
	return err
}

// accessPort parses a port that admission has already validated.
func accessPort(port string) int64 {
	n, _ := strconv.ParseInt(port, 10, 64)
	return n
}

// connectWithKeys runs the selected SSH access. The runner argument keeps the
// retry decision testable without starting an SSH client or weakening its setup.
func connectWithKeys(db *gorm.DB, user models.User, log *slog.Logger, accesses []models.AccessRight, remoteCmd string, jumpHosts []string, target sshLogTarget, run func(*gorm.DB, models.User, models.AccessRight) error) error {
	protocol := detectProtocol(remoteCmd)
	out := protocolOutput(protocol)
	if len(accesses) > 0 {
		_, _ = fmt.Fprintf(out, "Trying keys ...\n")
		var lastConnErr error
		for _, access := range accesses {
			if access.KeyId == uuid.Nil {
				_, _ = fmt.Fprintf(out, "- %s - Skip empty egress key.\n", access.Source)
				continue
			}
			_, _ = fmt.Fprintf(out, "- "+utils.BgGreenB("%s")+" - ID: %s "+utils.FgBlueB("%s-%d")+" [%s]...\n", access.Source, utils.ShortID(access.KeyId.String()), strings.ToUpper(access.KeyType), access.KeySize, access.KeyUpdatedAt.Format("2006-01-02"))

			if access.Type == "self" {
				if err := db.Model(&models.SelfAccess{}).Where("id = ?", access.ID).Update("last_connection", time.Now()).Error; err != nil {
					log.Warn("last_connection_update", slog.String("error", err.Error()))
				}
			} else {
				if err := db.Model(&models.GroupAccess{}).Where("id = ?", access.ID).Update("last_connection", time.Now()).Error; err != nil {
					log.Warn("last_connection_update", slog.String("error", err.Error()))
				}
			}

			// JIT MFA: if the group requires MFA and the user hasn't done global TOTP,
			// prompt for a TOTP code now. Opaque transfers cannot carry such a prompt.
			if access.MFARequired {
				if protocol != "ssh" {
					return fmt.Errorf("⛔ file transfers are unavailable when the access requires MFA")
				}
				if !user.TOTPEnabled || user.TOTPSecret == "" {
					if !CheckJITMFA(db, &user, log) {
						return fmt.Errorf("⛔ MFA validation failed")
					}
				}
			}

			log.Info("ssh_connect", slog.String("to", access.Source), slog.String("key_id", access.KeyId.String()))
			access.RemoteCmd = remoteCmd
			access.JumpHosts = jumpHosts
			err := run(db, user, access)
			if errors.Is(err, errAccessRevoked) {
				return err
			}
			if err != nil {
				log.Error("ssh_close", slog.String("to", access.Source), slog.String("error", err.Error()))
				_, _ = fmt.Fprintf(out, "%s Connection to %s failed: %v\n", utils.FgRedB("✖"), access.Source, err)
				lastConnErr = err
				// A remote command may have run before SSH returned an error,
				// including exit status 255. Never execute it with another key.
				// Host key verification failures are host-specific, not key-specific;
				// retrying other egress keys would only repeat the same error.
				if remoteCmd != "" || isHostKeyVerificationError(err) {
					return Reported(err)
				}
				continue
			}
			log.Info("ssh_close", slog.String("to", access.Source))
			return nil
		}
		if lastConnErr != nil {
			return Reported(lastConnErr)
		}
	}

	log.Warn("ssh_connect", slog.String("reason", "no_valid_key"))
	_, _ = fmt.Fprintf(out, "No usable SSH egress key found for %s@%s:%s.\n", target.user, target.host, target.port)
	_, _ = fmt.Fprintln(out, "Generate one with:")
	_, _ = fmt.Fprintln(out, "  selfGenerateEgressKey --type ed25519")
	return fmt.Errorf("no usable SSH egress key found for %s@%s:%s", target.user, target.host, target.port)
}

// inferSSHUsername resolves the SSH username to use when connecting to host:port
// without an explicit username. It queries the user's own accesses and group accesses
// using the same priority order as accessFilter. Returns ("", false) only when no
// access entry exists — the caller must then return an explicit error.
func inferSSHUsername(db *gorm.DB, user models.User, host string, port int64) (string, bool) {
	now := time.Now()

	// Self accesses first (higher priority than group).
	var sa models.SelfAccess
	if err := db.Where("user_id = ? AND server IN ? AND port = ? AND (expires_at IS NULL OR expires_at > ?)",
		user.ID, validation.HostReferences(host), port, now).
		Order("CASE WHEN username != '*' THEN 0 ELSE 1 END"). // exact before wildcard
		First(&sa).Error; err == nil {
		if u, ok := resolveAccessUsername(sa.Username); ok {
			return u, true
		}
	}

	// Group accesses.
	var groupIDs []uuid.UUID
	if err := db.Model(&models.UserGroup{}).Scopes(models.ActiveGroup).Where("user_id = ?", user.ID).
		Pluck("group_id", &groupIDs).Error; err == nil && len(groupIDs) > 0 {
		var ga models.GroupAccess
		if err := db.Scopes(models.ActiveGroup).Where("group_id IN ? AND server IN ? AND port = ? AND (expires_at IS NULL OR expires_at > ?)",
			groupIDs, validation.HostReferences(host), port, now).
			Order("CASE WHEN username != '*' THEN 0 ELSE 1 END").
			First(&ga).Error; err == nil {
			if u, ok := resolveAccessUsername(ga.Username); ok {
				return u, true
			}
		}
	}

	// Admin override: any access entry in the system for this host.
	if user.Role == models.RoleAdmin {
		var ga models.GroupAccess
		if err := db.Scopes(models.ActiveGroup).Where("server IN ? AND port = ? AND (expires_at IS NULL OR expires_at > ?)", validation.HostReferences(host), port, now).
			First(&ga).Error; err == nil {
			if u, ok := resolveAccessUsername(ga.Username); ok {
				return u, true
			}
		}
		var sa2 models.SelfAccess
		if err := db.Where("server IN ? AND port = ? AND (expires_at IS NULL OR expires_at > ?)", validation.HostReferences(host), port, now).
			First(&sa2).Error; err == nil {
			if u, ok := resolveAccessUsername(sa2.Username); ok {
				return u, true
			}
		}
	}

	return "", false
}

func resolveAccessUsername(username string) (string, bool) {
	switch {
	case username == "*":
		return config.Get().Security.DefaultWildcardUsername, true
	case username != "":
		return username, true
	default:
		return "", false
	}
}

// accessFilter returns the best-matching access right for the given user, target and protocol.
//
// Priority order (highest first):
//  1. User's own access, exact username match (score 4)
//  2. Group access, exact username match      (score 3)
//  3. User's own access, wildcard '*' match   (score 2)
//  4. Group access, wildcard '*' match        (score 1)
//  5. Admin override: any matching system access (score 0, admin only)
//
// Within the same score, ordering is stable (database insertion order).
func accessFilter(DB *gorm.DB, user models.User, username, host, port, protocol string) ([]models.AccessRight, error) {
	portInt, err := strconv.ParseInt(port, 10, 64)
	if err != nil {
		return nil, validation.WrapDBError(err, "error retrieving user groups")
	}

	clientIP := system.ClientIPFromEnv()
	now := time.Now()

	var candidates []accessCandidate

	// --- Self accesses (scores 2 and 4) ---
	var selfAccesses []models.SelfAccess
	if err = DB.Where(
		"user_id = ? AND (username = ? OR username = '*') AND server IN ? AND port = ? "+
			"AND (expires_at IS NULL OR expires_at > ?) AND (protocol = 'ssh' OR protocol = ?)",
		user.ID, username, validation.HostReferences(host), portInt, now, protocol,
	).Find(&selfAccesses).Error; err != nil {
		return nil, fmt.Errorf("error retrieving self accesses: %w", err)
	}
	for i := range selfAccesses {
		sa := &selfAccesses[i]
		score := scoreSelfWildcard
		reason := "self-wildcard"
		if sa.Username != "*" {
			score = scoreSelfExact
			reason = "self-exact"
		}
		candidates = append(candidates, accessCandidate{selfAccess: sa, score: score, reason: reason})
	}

	// --- Group accesses (scores 1 and 3) ---
	var userGroups []models.UserGroup
	if err = DB.Scopes(models.ActiveGroup).Where("user_id = ?", user.ID).Preload("Group").Find(&userGroups).Error; err != nil {
		return nil, fmt.Errorf("error retrieving user groups: %w", err)
	}
	groupIDs := make([]uuid.UUID, 0, len(userGroups))
	groupRoles := make(map[uuid.UUID]string, len(userGroups))
	hasGuestRole := false
	for _, ug := range userGroups {
		groupIDs = append(groupIDs, ug.GroupID)
		groupRoles[ug.GroupID] = ug.Role
		if ug.Role == models.GroupRoleGuest {
			hasGuestRole = true
		}
	}

	if len(groupIDs) > 0 {
		var groupAccesses []models.GroupAccess
		if err = DB.Where(
			"group_id IN ? AND (username = ? OR username = '*') AND server IN ? AND port = ? "+
				"AND (expires_at IS NULL OR expires_at > ?) AND (protocol = 'ssh' OR protocol = ?)",
			groupIDs, username, validation.HostReferences(host), portInt, now, protocol,
		).Scopes(models.ActiveGroup).Preload("Group").Find(&groupAccesses).Error; err != nil {
			return nil, validation.WrapDBError(err, "error retrieving group accesses")
		}

		// For guest-role users, collect their granular grants.
		var guestGrants []models.GroupGuestAccess
		if hasGuestRole {
			if err := DB.Where(
				"user_id = ? AND server IN ? AND port = ? AND username = ? AND "+
					"(protocol = 'ssh' OR protocol = ?) AND (expires_at IS NULL OR expires_at > ?)",
				user.ID, validation.HostReferences(host), portInt, username, protocol, now,
			).Find(&guestGrants).Error; err != nil {
				return nil, fmt.Errorf("error retrieving guest grants: %w", err)
			}
			// A guest grant is an additional restriction on top of the group's
			// access. Ignore grants whose own source-CIDR policy does not match.
			grantGroupIDs := make(map[uuid.UUID]bool, len(guestGrants))
			for i := range guestGrants {
				if ipAllowed(clientIP, guestGrants[i].AllowedFrom) {
					grantGroupIDs[guestGrants[i].GroupID] = true
				}
			}

			for i := range groupAccesses {
				ga := &groupAccesses[i]
				if groupRoles[ga.GroupID] == models.GroupRoleGuest && !grantGroupIDs[ga.GroupID] {
					continue
				}
				score := scoreGroupWildcard
				reason := "group-wildcard"
				if ga.Username != "*" {
					score = scoreGroupExact
					reason = "group-exact"
				}
				candidates = append(candidates, accessCandidate{groupAccess: ga, score: score, reason: reason})
			}
		} else {
			for i := range groupAccesses {
				ga := &groupAccesses[i]
				score := scoreGroupWildcard
				reason := "group-wildcard"
				if ga.Username != "*" {
					score = scoreGroupExact
					reason = "group-exact"
				}
				candidates = append(candidates, accessCandidate{groupAccess: ga, score: score, reason: reason})
			}
		}
	}

	// --- Admin override: any matching system access (score 0, last resort) ---
	if user.Role == models.RoleAdmin && len(candidates) == 0 {
		var adminSelfAccesses []models.SelfAccess
		if err = DB.Where(
			"(username = ? OR username = '*') AND server IN ? AND port = ? "+
				"AND (expires_at IS NULL OR expires_at > ?) AND (protocol = 'ssh' OR protocol = ?)",
			username, validation.HostReferences(host), portInt, now, protocol,
		).Find(&adminSelfAccesses).Error; err == nil {
			for i := range adminSelfAccesses {
				candidates = append(candidates, accessCandidate{
					selfAccess: &adminSelfAccesses[i],
					score:      scoreAdminOverride,
					reason:     "admin-override-self",
				})
			}
		}
		var adminGroupAccesses []models.GroupAccess
		if err = DB.Where(
			"(username = ? OR username = '*') AND server IN ? AND port = ? "+
				"AND (expires_at IS NULL OR expires_at > ?) AND (protocol = 'ssh' OR protocol = ?)",
			username, validation.HostReferences(host), portInt, now, protocol,
		).Scopes(models.ActiveGroup).Preload("Group").Find(&adminGroupAccesses).Error; err == nil {
			for i := range adminGroupAccesses {
				candidates = append(candidates, accessCandidate{
					groupAccess: &adminGroupAccesses[i],
					score:       scoreAdminOverride,
					reason:      "admin-override-group",
				})
			}
		}
	}

	if len(candidates) == 0 {
		return nil, denied("⛔ Access denied: no access entry found for %s@%s:%s.\n"+
			"Run: selfAddAccess --server %s --port %s --username %s",
			user.Username, username, host, host, port, username)
	}

	// Sort by score descending; stable so DB insertion order breaks ties.
	sort.SliceStable(candidates, func(i, j int) bool {
		return candidates[i].score > candidates[j].score
	})

	best := candidates[0]

	// IP allowance check.
	allowedFrom := ""
	if best.selfAccess != nil {
		allowedFrom = best.selfAccess.AllowedFrom
	} else if best.groupAccess != nil {
		allowedFrom = best.groupAccess.AllowedFrom
	}
	if !ipAllowed(clientIP, allowedFrom) {
		src := "personal"
		if best.groupAccess != nil {
			src = best.groupAccess.Group.Name
		}
		return nil, denied("⛔ Access denied: your IP %s is not in the allowed CIDRs for this access entry (%s)"+
			" — contact your admin to update the --from restriction",
			clientIP, src)
	}

	// Build the AccessRight from the best candidate.
	var access models.AccessRight
	if best.selfAccess != nil {
		access, err = buildSelfAccessRight(DB, slog.Default(), *best.selfAccess, username, best.reason)
	} else {
		access, err = buildGroupAccessRight(DB, slog.Default(), *best.groupAccess, username, best.reason)
	}
	if err != nil {
		return nil, err
	}

	return []models.AccessRight{access}, nil
}

// buildGroupAccessRight constructs an AccessRight from a GroupAccess entry and its egress key.
func buildGroupAccessRight(db *gorm.DB, log *slog.Logger, ga models.GroupAccess, requestedUsername, reason string) (models.AccessRight, error) {
	if err := db.First(&ga.Group, "id = ?", ga.GroupID).Error; err != nil {
		return models.AccessRight{}, fmt.Errorf("group no longer available: %w", err)
	}
	var key models.GroupEgressKey
	if err := db.Where("group_id = ?", ga.GroupID).First(&key).Error; err != nil &&
		!errors.Is(err, gorm.ErrRecordNotFound) {
		return models.AccessRight{}, validation.WrapDBError(fmt.Errorf("error retrieving egress key for group %v: %w", ga.GroupID, err), "database error")
	}

	sourcePrefix := "group"
	if reason == "admin-override-group" {
		sourcePrefix = "admin-group"
	}
	privateKey, err := decryptPrivKey(key.PrivKey)
	if err != nil {
		return models.AccessRight{}, fmt.Errorf("decrypt group egress key: %w", err)
	}

	access := models.AccessRight{
		ID:             ga.ID,
		Source:         sourcePrefix + "-" + ga.Group.Name,
		Username:       ga.Username,
		Server:         validation.UnbracketHost(ga.Server),
		Port:           ga.Port,
		Type:           "group",
		KeyId:          key.ID,
		KeyType:        key.Type,
		KeySize:        key.Size,
		KeyFingerprint: key.Fingerprint,
		KeyUpdatedAt:   key.UpdatedAt,
		PublicKey:      key.PubKey,
		PrivateKey:     privateKey,
		MFARequired:    ga.Group.MFARequired,
	}
	access.Username = normalizeWildcardUsername(access.Username, requestedUsername)
	return access, nil
}

// buildSelfAccessRight constructs an AccessRight from a SelfAccess entry and its egress key.
func buildSelfAccessRight(db *gorm.DB, log *slog.Logger, sa models.SelfAccess, requestedUsername, reason string) (models.AccessRight, error) {
	var key models.SelfEgressKey
	if err := db.Where("user_id = ?", sa.UserID).First(&key).Error; err != nil &&
		!errors.Is(err, gorm.ErrRecordNotFound) {
		return models.AccessRight{}, validation.WrapDBError(fmt.Errorf("error retrieving egress key for user %v: %w", sa.UserID, err), "database error")
	}

	sourcePrefix := "account"
	if reason == "admin-override-self" {
		sourcePrefix = "admin-account"
	}
	privateKey, err := decryptPrivKey(key.PrivKey)
	if err != nil {
		return models.AccessRight{}, fmt.Errorf("decrypt personal egress key: %w", err)
	}

	access := models.AccessRight{
		ID:             sa.ID,
		Source:         sourcePrefix + "-" + sa.Username,
		Username:       sa.Username,
		Server:         validation.UnbracketHost(sa.Server),
		Port:           sa.Port,
		Type:           "self",
		KeyId:          key.ID,
		KeyType:        key.Type,
		KeySize:        key.Size,
		KeyFingerprint: key.Fingerprint,
		KeyUpdatedAt:   key.UpdatedAt,
		PublicKey:      key.PubKey,
		PrivateKey:     privateKey,
	}
	access.Username = normalizeWildcardUsername(access.Username, requestedUsername)
	return access, nil
}

// decryptPrivKey authenticates stored ciphertext before exposing a private key.
func decryptPrivKey(raw string) (string, error) {
	return cryptokey.DecryptOrPassThrough(raw)
}

// normalizeWildcardUsername replaces a wildcard username '*' with the requested username.
// Falls back to "root" only when no username was explicitly requested (wildcard access,
// no username specified — the access entry grants unrestricted user access).
func normalizeWildcardUsername(stored, requested string) string {
	if stored != "*" {
		return stored
	}
	if requested != "" {
		return requested
	}
	return config.Get().Security.DefaultWildcardUsername
}

// detectProtocol inspects the remote command string to determine the access protocol.
// Returns "ssh" for interactive sessions, or the specific protocol otherwise.
func detectProtocol(remoteCmd string) string {
	protocol, _, err := transfer.Prepare(remoteCmd)
	if err != nil {
		return "ssh"
	}
	return protocol
}

// TransferProtocol reports the binary transfer protocol requested by an SSH
// command line. It accepts both the ForceCommand form (one raw command string)
// and a split argument form. "ssh" means that stdout can carry human messages.
func TransferProtocol(parts ...string) string {
	raw := strings.TrimSpace(strings.Join(parts, " "))
	if raw == "" {
		return "ssh"
	}
	if strings.HasPrefix(raw, "sftp-session") {
		return "sftp"
	}
	clean, _, err := extractForwardHops(raw)
	if err != nil {
		return "ssh"
	}
	_, _, _, remoteCmd, err := parseSSHCommand(clean)
	if err != nil || remoteCmd == "" {
		return "ssh"
	}
	return detectProtocol(remoteCmd)
}

// IsOpaqueTransfer reports whether the command carries a binary protocol on
// stdout and therefore must not receive human-oriented output on that stream.
func IsOpaqueTransfer(parts ...string) bool {
	protocol := TransferProtocol(parts...)
	return protocol != "" && protocol != "ssh"
}

// protocolOutput keeps binary transfer stdout untouched. Human-readable
// diagnostics for opaque protocols go to stderr, which rsync/scp do not use
// for their protocol stream.
func protocolOutput(protocol string) io.Writer {
	if protocol != "" && protocol != "ssh" {
		return os.Stderr
	}
	return os.Stdout
}

// CheckJITMFA requires enrollment and verifies a TOTP or backup code before an
// SSH or database connection whose group requires MFA.
func CheckJITMFA(db *gorm.DB, user *models.User, log *slog.Logger) bool {
	if user.TOTPSecret == "" {
		log.Warn("mfa_failure", slog.String("reason", "no totp secret"))
		fmt.Fprintln(os.Stderr, "⛔ This access requires MFA. Configure TOTP before connecting.")
		return false
	}
	return promptTOTP(db, user, log)
}

func promptTOTP(db *gorm.DB, user *models.User, log *slog.Logger) bool {
	for attempt := 1; attempt <= config.Get().MFA.MaxAttempts; attempt++ {
		reservation, reserveErr := mfa.ReserveAttempt(db, user, config.Get().MFA.MaxAttempts, time.Now())
		if reserveErr != nil {
			log.Warn("mfa_failure", slog.String("reason", "attempt_budget_unavailable"), slog.String("user", user.Username))
			fmt.Fprintln(os.Stderr, "⛔ MFA unavailable or attempt limit reached. Retry later.")
			return false
		}
		fmt.Printf("🔐 This group requires MFA. Enter TOTP code (or backup code) [attempt %d/%d]: ", attempt, config.Get().MFA.MaxAttempts)
		reader := bufio.NewReader(os.Stdin)
		code, err := reader.ReadString('\n')
		if err != nil {
			log.Warn("mfa_error", slog.String("event", "mfa_totp"), slog.String("user", user.Username), slog.String("error", err.Error()))
			fmt.Fprintln(os.Stderr, "⛔ Could not read TOTP code.")
			return false
		}
		code = strings.TrimSpace(code)
		if !reservation.Valid(time.Now()) {
			log.Warn("mfa_failure", slog.String("reason", "attempt_reservation_expired"), slog.String("user", user.Username))
			return false
		}
		matchedTOTP, verifyErr := mfa.VerifyAndConsumeTOTP(db, user, code)
		if verifyErr != nil {
			log.Warn("mfa_error", slog.String("reason", "totp_consumption_failed"), slog.String("user", user.Username))
			return false
		}
		if matchedTOTP {
			log.Info("mfa_success", slog.String("event", "mfa_totp"), slog.String("user", user.Username))
			return reservation.Success() == nil
		}
		if user.BackupCodes != "" {
			matched, err := mfa.VerifyAndConsumeBackupCode(db, user, code)
			if err != nil {
				log.Warn("mfa_error", slog.String("event", "mfa_backup_code"), slog.String("user", user.Username), slog.String("error", err.Error()))
			} else if matched {
				log.Info("mfa_success", slog.String("event", "mfa_backup_code"), slog.String("user", user.Username))
				return reservation.Success() == nil
			}
		}
		if attempt < config.Get().MFA.MaxAttempts {
			fmt.Println("⛔ Invalid TOTP or backup code. Try again.")
			time.Sleep(time.Duration(attempt) * time.Duration(config.Get().MFA.BackoffBase)) // linear backoff
		}
	}
	log.Warn("mfa_failure", slog.String("event", "mfa_totp"), slog.String("user", user.Username))
	fmt.Println("⛔ Invalid TOTP or backup code. Access denied.")
	return false
}

// ipAllowed checks whether clientIP is permitted by an allowedFrom CIDR list.
// Empty allowedFrom means unrestricted.
// Returns false when the clientIP cannot be parsed (fail-closed).
func ipAllowed(clientIP, allowedFrom string) bool {
	if allowedFrom == "" {
		return true
	}
	if clientIP == "" {
		return false
	}
	ip := net.ParseIP(clientIP)
	if ip == nil {
		slog.Warn("ip_parse_failed", slog.String("client_ip", clientIP))
		return false
	}
	for _, cidr := range strings.Split(allowedFrom, ",") {
		cidr = strings.TrimSpace(cidr)
		if cidr == "" {
			continue
		}
		_, network, err := net.ParseCIDR(cidr)
		if err == nil && network.Contains(ip) {
			return true
		}
	}
	return false
}

// parseSSHCommand parses an SSH command string into user, host, port, and optional remote command.
// Supported formats:
//
//	user@host
//	user@host:port
//	user@host -p port
//	user@host command args...
//	user@host -p port command args...
func parseSSHCommand(command string) (user, host, port, remoteCmd string, err error) {
	command = strings.TrimSpace(command)
	tokens, err := commandline.Scan(command)
	if err != nil {
		return "", "", "", "", err
	}
	if len(tokens) == 0 {
		return "", "", "", "", errors.New("empty command")
	}

	// First token must be [user@]host or [user@]host:port
	target := tokens[0].Value
	rest := tokens[1:]

	// Extract user and host[:port]
	if idx := strings.Index(target, "@"); idx >= 0 {
		user = target[:idx]
		target = target[idx+1:]
	}

	// A bare IPv6 literal is always a host; an attached port needs brackets.
	if strings.HasPrefix(target, "[") {
		if bracketEnd := strings.LastIndex(target, "]"); bracketEnd >= 0 {
			host = target[1:bracketEnd]
			suffix := target[bracketEnd+1:]
			if suffix != "" {
				if !strings.HasPrefix(suffix, ":") || len(suffix) == 1 {
					return "", "", "", "", fmt.Errorf("invalid bracketed IPv6 host %q", target)
				}
				port = suffix[1:]
			}
		} else {
			return "", "", "", "", fmt.Errorf("invalid bracketed IPv6 host %q", target)
		}
	} else if net.ParseIP(target) != nil {
		host = target
	} else if idx := strings.LastIndex(target, ":"); idx >= 0 {
		// host:port form
		host = target[:idx]
		port = target[idx+1:]
	} else {
		host = target
	}

	// Parse remaining tokens for -p flag and remote command
	for i := 0; i < len(rest); i++ {
		if rest[i].Value == "-p" && i+1 < len(rest) {
			port = rest[i+1].Value
			i++
		} else {
			remoteCmd = command[rest[i].Start:]
			break
		}
	}

	if port == "" {
		port = strconv.FormatInt(config.Get().SSH.DefaultPort, 10)
	}

	portInt, err := strconv.ParseInt(port, 10, 64)
	if err != nil || !validation.IsValidPort(portInt) {
		return "", "", "", "", fmt.Errorf("invalid port: %q (must be 1-65535)", port)
	}

	// Connect infers an omitted username from stored accesses, or rejects it if
	// no username can be resolved.
	if host == "" {
		return "", "", "", "", errors.New("invalid format: missing host")
	}
	return user, host, port, remoteCmd, nil
}

// splitHostRealmChain is superseded by the -F flag syntax. Kept for reference only.
// Use extractForwardHops instead.

// SSHHop represents a single intermediate bastion in a -F forwarding chain.
type SSHHop struct {
	User string
	Host string
	Port string
}

// extractForwardHops pulls out --via user@host[:port] flags before the remote command.
// Returns the cleaned command string (without -F tokens) and the ordered hop slice.
// Hop order follows the user-specified order (outermost to innermost).
func extractForwardHops(params string) (string, []SSHHop, error) {
	tokens, err := commandline.Scan(params)
	if err != nil {
		return "", nil, err
	}
	var clean []string
	var hops []SSHHop
	for i := 0; i < len(tokens); i++ {
		if i > 0 && tokens[i].Value == "--via" {
			if i+1 >= len(tokens) {
				return "", nil, fmt.Errorf("--via requires an argument (user@host[:port])")
			}
			i++
			hop, err := parseHop(tokens[i].Value)
			if err != nil {
				return "", nil, fmt.Errorf("invalid --via hop %q: %w", tokens[i].Value, err)
			}
			hops = append(hops, hop)
		} else if i == 0 || tokens[i].Value == "-p" {
			clean = append(clean, params[tokens[i].Start:tokens[i].End])
			if i > 0 && i+1 < len(tokens) {
				i++
				clean = append(clean, params[tokens[i].Start:tokens[i].End])
			}
		} else {
			// Everything after the remote executable belongs to that command,
			// including quoted paths or arguments named --via.
			clean = append(clean, params[tokens[i].Start:])
			break
		}
	}
	return strings.Join(clean, " "), hops, nil
}

// parseHop parses "[user@]host[:port]" into an SSHHop.
func parseHop(s string) (SSHHop, error) {
	hop := SSHHop{Port: strconv.FormatInt(config.Get().SSH.DefaultPort, 10)}
	s = strings.TrimSpace(s)
	if idx := strings.Index(s, "@"); idx >= 0 {
		hop.User = s[:idx]
		s = s[idx+1:]
	}
	if strings.HasPrefix(s, "[") {
		bracketEnd := strings.LastIndex(s, "]")
		if bracketEnd < 0 {
			return SSHHop{}, fmt.Errorf("invalid bracketed IPv6 host %q", s)
		}
		hop.Host = s[1:bracketEnd]
		suffix := s[bracketEnd+1:]
		if suffix != "" {
			if !strings.HasPrefix(suffix, ":") || len(suffix) == 1 {
				return SSHHop{}, fmt.Errorf("invalid bracketed IPv6 host %q", s)
			}
			hop.Port = suffix[1:]
		}
	} else if net.ParseIP(s) != nil {
		hop.Host = s
	} else if idx := strings.LastIndex(s, ":"); idx >= 0 {
		hop.Host = s[:idx]
		hop.Port = s[idx+1:]
	} else {
		hop.Host = s
	}
	if hop.Host == "" {
		return SSHHop{}, fmt.Errorf("missing host")
	}
	if !validation.IsValidHostReference(hop.Host) {
		return SSHHop{}, fmt.Errorf("invalid host %q", hop.Host)
	}
	portInt, err := strconv.ParseInt(hop.Port, 10, 64)
	if err != nil || !validation.IsValidPort(portInt) {
		return SSHHop{}, fmt.Errorf("invalid port %q", hop.Port)
	}
	return hop, nil
}

// formatJumpHosts converts SSHHop slice to SSH -J strings ("user@host:port").
func formatJumpHosts(hops []SSHHop) []string {
	out := make([]string, len(hops))
	for i, h := range hops {
		host := formatHostPortHost(h.Host)
		if h.User != "" {
			out[i] = h.User + "@" + host + ":" + h.Port
		} else {
			out[i] = host + ":" + h.Port
		}
	}
	return out
}

// formatHopChain returns a readable chain string for logging: "user@h1:p->user@h2:p".
func formatHopChain(hops []SSHHop) string {
	parts := make([]string, len(hops))
	for i, h := range hops {
		host := formatHostPortHost(h.Host)
		if h.User != "" {
			parts[i] = h.User + "@" + host + ":" + h.Port
		} else {
			parts[i] = host + ":" + h.Port
		}
	}
	return strings.Join(parts, "->")
}

func formatHostPortHost(host string) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "[" + host + "]"
	}
	return host
}

// resolveRealmHop looks up a named realm in the DB and returns its bastion endpoint.
// Used when a -F hop matches a registered realm name rather than a direct address.
func resolveRealmHop(db *gorm.DB, realmName string) (string, string, error) {
	// Realms feature disabled: refuse -F / --via jumps entirely.
	if !config.Get().Realms.Enabled {
		return "", "", fmt.Errorf("⛔ Realms are disabled")
	}
	realmName = strings.ToLower(strings.TrimSpace(realmName))
	var realm models.Realm
	if err := db.Where("name = ? AND enabled = ?", realmName, true).First(&realm).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return "", "", fmt.Errorf("⛔ Realm '%s' is not configured or disabled", realmName)
		}
		return "", "", validation.WrapDBError(err, "error resolving realm")
	}
	hopHost := strings.TrimSpace(realm.BastionHost)
	if hopHost == "" {
		hopHost = realm.Name
	}
	if !validation.IsValidHostReference(hopHost) {
		return "", "", fmt.Errorf("⛔ Realm '%s' has invalid bastion host '%s'", realm.Name, hopHost)
	}
	hopPort := realm.BastionPort
	if hopPort == 0 {
		hopPort = config.Get().SSH.DefaultPort
	}
	if !validation.IsValidPort(hopPort) {
		return "", "", fmt.Errorf("⛔ Realm '%s' has invalid bastion port %d", realm.Name, hopPort)
	}
	return hopHost, strconv.FormatInt(hopPort, 10), nil
}

// resolveForcedHost resolves an alias hostname to its underlying access target.
func resolveForcedHost(db *gorm.DB, user models.User, forcedHostname string) (models.Aliases, error) {
	host := models.Aliases{}

	err := db.
		Where("LOWER(resolve_from) = ? AND user_id = ?", strings.ToLower(forcedHostname), user.ID).
		First(&host).Error
	if err == nil {
		return host, nil
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		return host, validation.WrapDBError(err, "error retrieving user host")
	}

	var groupIDs []uuid.UUID
	err = db.Model(&models.UserGroup{}).Scopes(models.ActiveGroup).
		Where("user_id = ?", user.ID).
		Pluck("group_id", &groupIDs).Error
	if err != nil {
		return host, validation.WrapDBError(err, "error retrieving self accesses")
	}

	if len(groupIDs) == 0 {
		return host, nil
	}

	var aliases []models.Aliases
	err = db.Scopes(models.ActiveGroup).Preload("Group").
		Where("group_id IN (?)", groupIDs).
		Find(&aliases).Error
	if err != nil {
		return host, validation.WrapDBError(err, "error retrieving group host")
	}
	if len(aliases) == 0 {
		return host, nil
	}

	var explicitMatches []models.Aliases
	var exactMatches []models.Aliases
	for _, alias := range aliases {
		if alias.Group != nil && strings.EqualFold(alias.Group.Name+"-"+alias.ResolveFrom, forcedHostname) {
			explicitMatches = append(explicitMatches, alias)
		}
		if strings.EqualFold(alias.ResolveFrom, forcedHostname) {
			exactMatches = append(exactMatches, alias)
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
		for _, alias := range candidates {
			if alias.Group != nil {
				groups = append(groups, alias.Group.Name)
			}
		}
		sort.Strings(groups)
		return host, fmt.Errorf("alias '%s' is ambiguous across groups: %s; use <group>-%s", forcedHostname, strings.Join(groups, ", "), forcedHostname)
	}

	return host, nil
}

// TCPProxy establishes a raw TCP tunnel to host:port after verifying the user has at least
// one access entry for that host. Used for transparent SCP/SFTP/rsync passthrough.
// Client-side config example:
//
// Host target
//
//	ProxyCommand ssh -p 2222 -- %r@bastion "-W [%h]:%p"
func TCPProxy(db *gorm.DB, user models.User, logger slog.Logger, host, port string) error {
	if err := mfa.OpaqueTransportError(user, "TCP proxy (-W)"); err != nil {
		return err
	}
	portInt, err := strconv.ParseInt(port, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid port: %w", err)
	}

	sshFrom := system.ClientIPFromEnv()
	log := logger.With(
		slog.String("user", user.Username),
		slog.String("from", sshFrom),
		slog.String("target_host", host),
		slog.String("target_port", port),
	)

	// Resolve alias (e.g. "test" → actual hostname/IP), mirroring SSHConnect behaviour.
	forcedHost, err := resolveForcedHost(db, user, host)
	if err != nil {
		log.Error("alias_resolved", slog.String("error", err.Error()))
		return fmt.Errorf("error searching host: %w", err)
	}
	if forcedHost.Host != "" {
		log.Info("alias_resolved", slog.String("alias", host), slog.String("to", forcedHost.Host))
		host = validation.UnbracketHost(forcedHost.Host)
	}

	access, err := tcpProxyAccessFilter(db, log, user, host, portInt)
	if err != nil {
		log.Warn("tcp_proxy", slog.String("reason", "access_denied"), slog.String("error", err.Error()))
		return err
	}

	// Raw TCP proxy is an opaque byte stream; it cannot safely carry an MFA
	// prompt without corrupting the protocol spoken by the client.
	if access.MFARequired {
		log.Warn("mfa_unavailable", slog.String("event", "mfa_totp"), slog.String("reason", "tcp_proxy_jit_mfa"), slog.String("to", access.Source))
		return fmt.Errorf("⛔ TCP proxy (-W) is unavailable when this access requires JIT MFA. Use an interactive SSH/SFTP flow instead")
	}

	describeCurrentSession(db, host, port)
	grant := grantRequest{host: host, port: portInt, protocol: "ssh", tcpProxy: true}
	ctx, stopWatch := watchAccess(db, log, func(ctx context.Context) error {
		return accessGranted(db.WithContext(ctx), user, grant)
	})
	defer stopWatch()
	log.Info("tcp_proxy")
	err = tcpProxy.ProxyContext(ctx, host, port)
	if revoked(ctx) {
		return Reported(errAccessRevoked)
	}
	if err != nil {
		log.Error("tcp_proxy", slog.String("error", err.Error()))
		return err
	}
	log.Info("tcp_proxy_closed")
	return nil
}

// SFTPSession handles sftp passthrough by acting as a minimal SSH server on
// stdin/stdout, connecting to the target with the bastion's egress key and
// proxying the sftp subsystem — no client key on the target needed.
//
// Invoked when SSH_ORIGINAL_COMMAND = "sftp-session user@host:port".
// The client must pin the stable SFTP proxy host key in known_hosts for the
// SSH host alias used on the client side (e.g. "my-server"), not for the
// bastion hostname used inside ProxyCommand.
func SFTPSession(db *gorm.DB, user models.User, logger slog.Logger, params string) error {
	if !config.Get().SFTP.Enabled {
		return fmt.Errorf("SFTP transfers are disabled")
	}
	if err := mfa.OpaqueTransportError(user, "SFTP proxy (sftp-session)"); err != nil {
		return err
	}
	sshUser, sshHost, sshPort, _, err := parseSSHCommand(params)
	if err != nil {
		return fmt.Errorf("invalid sftp-session command: %w", err)
	}

	// Connection policy: block target username "root" when the policy is on.
	if config.Get().DenyRootTarget.Enabled && sshUser == "root" {
		return fmt.Errorf("⛔ Connections to the 'root' target are not allowed")
	}

	sshFrom := system.ClientIPFromEnv()
	requestedTarget := sshLogTarget{user: sshUser, host: sshHost, port: sshPort}
	effectiveTarget := requestedTarget
	log := buildSSHLogger(logger, user.Username, sshFrom, "", requestedTarget, effectiveTarget, "")

	// Resolve alias (e.g. "master2" → actual hostname/IP).
	forcedHost, err := resolveForcedHost(db, user, sshHost)
	if err != nil {
		log.Error("alias_resolved", slog.String("error", err.Error()))
		return fmt.Errorf("error searching host: %w", err)
	}
	if forcedHost.Host != "" {
		log.Info("alias_resolved", slog.String("alias", sshHost), slog.String("to", forcedHost.Host))
		sshHost = validation.UnbracketHost(forcedHost.Host)
		effectiveTarget.host = sshHost
		log = buildSSHLogger(logger, user.Username, sshFrom, "", requestedTarget, effectiveTarget, "")
	}

	accesses, err := accessFilter(db, user, sshUser, sshHost, sshPort, "sftp")
	if err != nil {
		log.Warn("sftp_session", slog.String("reason", "access_denied"), slog.String("error", err.Error()))
		return err
	}
	if len(accesses) == 0 {
		log.Warn("sftp_session", slog.String("reason", "no_matching_access"))
		return fmt.Errorf("⛔ Access denied for %s to %s@%s:%s", user.Username, sshUser, sshHost, sshPort)
	}

	access := accesses[0]
	// Without a requested username, a wildcard entry resolves to the configured
	// default, so the root policy must also apply to the effective account.
	if config.Get().DenyRootTarget.Enabled && access.Username == "root" {
		log.Warn("sftp_session", slog.String("reason", "access_denied"))
		return fmt.Errorf("⛔ Connections to the 'root' target are not allowed")
	}
	if access.MFARequired {
		return fmt.Errorf("SFTP proxy is unavailable when this access requires JIT MFA; use an interactive SSH flow")
	}

	if err := sshConnector.CheckAndUpdateHostKey(db, user, access.Server, access.Port); err != nil {
		log.Warn("sftp_session", slog.String("reason", "host_key_verification_failed"), slog.String("error", err.Error()))
		return err
	}

	describeCurrentSession(db, access.Server, strconv.FormatInt(access.Port, 10))
	grant := grantRequest{username: sshUser, host: sshHost, port: accessPort(sshPort), protocol: "sftp"}
	ctx, stopWatch := watchAccess(db, log, func(ctx context.Context) error {
		return accessGranted(db.WithContext(ctx), user, grant)
	})
	defer stopWatch()
	log.Info("sftp_session", slog.String("to", access.Source), slog.String("effective_user", access.Username))
	err = sftpProxy.ProxyContext(ctx, db, access)
	if revoked(ctx) {
		return Reported(errAccessRevoked)
	}
	if err != nil {
		log.Error("sftp_session", slog.String("error", err.Error()))
		return err
	}
	log.Info("sftp_session_closed")
	return nil
}

// tcpProxyAccessFilter resolves a policy-compliant access entry for raw TCP proxying (-W).
// Because SSH payload is opaque in raw tunnel mode, the proxy only accepts accesses declared
// for protocol=ssh and still enforces TTL, IP CIDR and group JIT MFA policy.
func tcpProxyAccessFilter(db *gorm.DB, log *slog.Logger, user models.User, host string, port int64) (models.AccessRight, error) {
	now := time.Now()
	clientIP := system.ClientIPFromEnv()

	var selfAccesses []models.SelfAccess
	if err := db.Where(
		"user_id = ? AND server IN ? AND port = ? AND protocol = 'ssh' AND (expires_at IS NULL OR expires_at > ?)",
		user.ID, validation.HostReferences(host), port, now,
	).Find(&selfAccesses).Error; err != nil {
		return models.AccessRight{}, fmt.Errorf("⛔ Access denied: failed to resolve personal access: %w", err)
	}

	var groupAccesses []models.GroupAccess
	var groupIDs []uuid.UUID
	var userGroups []models.UserGroup
	if err := db.Scopes(models.ActiveGroup).Where("user_id = ?", user.ID).Find(&userGroups).Error; err != nil {
		return models.AccessRight{}, fmt.Errorf("⛔ Access denied: failed to resolve user groups: %w", err)
	}
	groupRoles := make(map[uuid.UUID]string, len(userGroups))
	hasGuestRole := false
	for _, ug := range userGroups {
		groupIDs = append(groupIDs, ug.GroupID)
		groupRoles[ug.GroupID] = ug.Role
		if ug.Role == models.GroupRoleGuest {
			hasGuestRole = true
		}
	}
	if len(groupIDs) > 0 {
		if err := db.Where(
			"group_id IN ? AND server IN ? AND port = ? AND protocol = 'ssh' AND (expires_at IS NULL OR expires_at > ?)",
			groupIDs, validation.HostReferences(host), port, now,
		).Scopes(models.ActiveGroup).Preload("Group").Find(&groupAccesses).Error; err != nil {
			return models.AccessRight{}, fmt.Errorf("⛔ Access denied: failed to resolve group access: %w", err)
		}
	}

	if len(selfAccesses) == 0 && len(groupAccesses) == 0 && user.Role == models.RoleAdmin {
		// Admin override, but still constrained by protocol, TTL and source CIDR.
		if err := db.Where(
			"server IN ? AND port = ? AND protocol = 'ssh' AND (expires_at IS NULL OR expires_at > ?)",
			validation.HostReferences(host), port, now,
		).Find(&selfAccesses).Error; err != nil {
			return models.AccessRight{}, fmt.Errorf("⛔ Access denied: failed to resolve admin self access: %w", err)
		}
		if err := db.Where(
			"server IN ? AND port = ? AND protocol = 'ssh' AND (expires_at IS NULL OR expires_at > ?)",
			validation.HostReferences(host), port, now,
		).Scopes(models.ActiveGroup).Preload("Group").Find(&groupAccesses).Error; err != nil {
			return models.AccessRight{}, fmt.Errorf("⛔ Access denied: failed to resolve admin group access: %w", err)
		}
	}

	for _, sa := range selfAccesses {
		if !ipAllowed(clientIP, sa.AllowedFrom) {
			continue
		}
		access, err := buildSelfAccessRight(db, log, sa, "", "tcp-proxy-self")
		if err == nil {
			return access, nil
		}
	}

	// For guest-role users, collect their granular grants.
	var guestGrantGroupIDs map[uuid.UUID]bool
	if hasGuestRole {
		var guestGrants []models.GroupGuestAccess
		if err := db.Where(
			"user_id = ? AND server IN ? AND port = ? AND protocol = 'ssh' AND (expires_at IS NULL OR expires_at > ?)",
			user.ID, validation.HostReferences(host), port, now,
		).Find(&guestGrants).Error; err != nil {
			return models.AccessRight{}, fmt.Errorf("error retrieving guest grants: %w", err)
		}
		guestGrantGroupIDs = make(map[uuid.UUID]bool, len(guestGrants))
		for i := range guestGrants {
			if ipAllowed(clientIP, guestGrants[i].AllowedFrom) {
				guestGrantGroupIDs[guestGrants[i].GroupID] = true
			}
		}
	}

	for _, ga := range groupAccesses {
		if hasGuestRole && groupRoles[ga.GroupID] == models.GroupRoleGuest && !guestGrantGroupIDs[ga.GroupID] {
			continue
		}
		if !ipAllowed(clientIP, ga.AllowedFrom) {
			continue
		}
		reason := "tcp-proxy-group"
		if user.Role == models.RoleAdmin && len(groupIDs) == 0 {
			reason = "admin-override-group"
		}
		access, err := buildGroupAccessRight(db, log, ga, "", reason)
		if err == nil {
			return access, nil
		}
	}

	return models.AccessRight{}, denied("⛔ Access denied: no eligible SSH access entry for %s to %s:%d", user.Username, host, port)
}
