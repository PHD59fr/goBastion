// Package sessions lets administrators see and stop running bastion sessions.
package sessions

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"goBastion/internal/commands/cmdhelper"
	"goBastion/internal/config"
	"goBastion/internal/models"
	"goBastion/internal/sessionlive"
	"goBastion/internal/utils"
	"goBastion/internal/utils/console"
	"goBastion/internal/utils/validation"

	"gorm.io/gorm"
)

// sessionIDPrefix also keeps LIKE wildcards out of the lookup.
var sessionIDPrefix = regexp.MustCompile(`^[0-9a-fA-F-]{8,36}$`)

func show(title, blockType, subtitle string, body ...string) {
	console.DisplayBlock(console.ContentBlock{
		Title:     title,
		BlockType: blockType,
		Sections:  []console.SectionContent{{SubTitle: subtitle, Body: body}},
	})
}

// silentAfter is several missed heartbeats, with room for clock differences.
const silentAfter = 3 * time.Minute

// dropStale forgets local registrations whose process is gone. Other instances
// cannot be checked from here; silent reports their missing heartbeat.
func dropStale(db *gorm.DB) error {
	return sessionlive.CleanupStale(db, config.InstanceID())
}

func silent(s models.ActiveSession) bool {
	return s.InstanceID != config.InstanceID() && time.Since(s.UpdatedAt) > silentAfter
}

const maxTargetWidth = 28

func shortKind(kind string) string {
	switch kind {
	case "interactive_shell":
		return "shell"
	case "tcp_proxy":
		return "tcp"
	}
	return kind
}

func shorten(v string, n int) string {
	if len(v) <= n {
		return v
	}
	return v[:n-1] + "…"
}

func dash(v string) string {
	if v == "" {
		return "-"
	}
	return v
}

// idle reports time since the last terminal input. Sessions without a
// terminal (TCP proxy, SFTP, SCP, commands without -t) and rows from older
// binaries show "-". Granularity is the heartbeat interval.
func idle(s models.ActiveSession, now time.Time) string {
	if s.LastActivityAt == nil {
		return "-"
	}
	d := now.Sub(*s.LastActivityAt)
	// A terminal last read before the session started cannot be idle longer
	// than the session has existed.
	d = max(0, min(d, now.Sub(s.CreatedAt)))
	return duration(d)
}

func duration(d time.Duration) string {
	d = d.Round(time.Second)
	switch {
	case d >= 24*time.Hour:
		return fmt.Sprintf("%dd%02dh", int(d.Hours())/24, int(d.Hours())%24)
	case d >= time.Hour:
		return fmt.Sprintf("%dh%02dm", int(d.Hours()), int(d.Minutes())%60)
	case d >= time.Minute:
		return fmt.Sprintf("%dm%02ds", int(d.Minutes()), int(d.Seconds())%60)
	}
	return fmt.Sprintf("%ds", int(d.Seconds()))
}

// List displays the registered sessions of every instance sharing the database.
func List(db *gorm.DB, u *models.User, args []string) error {
	const title = "Active Sessions"
	if !u.CanDo(db, "adminListSessions", "") {
		show(title, "error", "Access Denied", "Only administrators can list sessions.")
		return errors.New("access denied")
	}
	fs := flag.NewFlagSet("adminListSessions", flag.ContinueOnError)
	var username string
	fs.StringVar(&username, "user", "", "Filter by username")
	var usage bytes.Buffer
	fs.SetOutput(&usage)
	if err := cmdhelper.Parse(fs, args); err != nil {
		show(title, "error", "Usage", "adminListSessions [--user <username>]")
		return err
	}
	if err := dropStale(db); err != nil {
		show(title, "error", "Error", "The session registry is unavailable.")
		return fmt.Errorf("clean session registry: %w", err)
	}
	query := db.Order("created_at")
	if username != "" {
		query = query.Where("username = ?", username)
	}
	var active []models.ActiveSession
	if err := query.Find(&active).Error; err != nil {
		show(title, "error", "Error", "The session registry is unavailable.")
		return fmt.Errorf("list sessions: %w", err)
	}
	if len(active) == 0 {
		show(title, "info", "Sessions", "No active session.")
		return nil
	}
	// Keep the table narrow: each column is as wide as its content, the
	// instance only matters when several share the database, and AGE replaces
	// the start time.
	now := time.Now()
	instances := map[string]bool{}
	cells := [][]string{{"ID", "USER", "KIND", "TARGET", "FROM", "IDLE", "AGE"}}
	for _, s := range active {
		instances[s.InstanceID] = true
		cells = append(cells, []string{utils.ShortID(s.SessionID), s.Username, shortKind(s.Kind),
			shorten(dash(s.Target), maxTargetWidth), dash(s.SourceIP), idle(s, now), duration(now.Sub(s.CreatedAt))})
	}
	multi := len(instances) > 1
	if multi {
		cells[0] = append(cells[0], "INSTANCE")
		for i, s := range active {
			cells[i+1] = append(cells[i+1], s.InstanceID)
		}
	}
	widths := make([]int, len(cells[0]))
	for _, r := range cells {
		for i, c := range r {
			widths[i] = max(widths[i], len(c))
		}
	}
	render := func(r []string) string {
		parts := make([]string, len(r))
		for i, c := range r {
			parts[i] = fmt.Sprintf("%-*s", widths[i], c)
		}
		return strings.TrimRight(strings.Join(parts, "  "), " ")
	}
	body := []string{render(cells[0])}
	for i, s := range active {
		line := render(cells[i+1])
		if s.KillRequestedBy != "" {
			line += "  (stop requested by " + s.KillRequestedBy + ")"
		}
		if silent(s) {
			line += "  (no recent heartbeat)"
		}
		body = append(body, line)
	}
	show(title, "success", fmt.Sprintf("%d session(s)", len(active)), body...)
	return nil
}

// Kill requests the termination of one session, or of every session of a user.
// The owning process notices the request through its authorization monitor.
func Kill(db *gorm.DB, u *models.User, log *slog.Logger, args []string) error {
	const title = "Stop Session"
	const synopsis = "adminKillSession --id <session id or 8+ character prefix> | --user <username>"
	if !u.CanDo(db, "adminKillSession", "") {
		show(title, "error", "Access Denied", "Only administrators can stop sessions.")
		return errors.New("access denied")
	}
	fs := flag.NewFlagSet("adminKillSession", flag.ContinueOnError)
	var id, username string
	fs.StringVar(&id, "id", "", "Session ID")
	fs.StringVar(&username, "user", "", "Stop every session of this user")
	var usage bytes.Buffer
	fs.SetOutput(&usage)
	if err := cmdhelper.Parse(fs, args); err != nil || (id == "") == (username == "") {
		show(title, "error", "Usage", synopsis)
		return errors.New("exactly one of --id or --user is required")
	}

	if err := dropStale(db); err != nil {
		show(title, "error", "Error", "The session registry is unavailable.")
		return fmt.Errorf("clean session registry: %w", err)
	}
	query := db.Model(&models.ActiveSession{})
	if id != "" {
		if !sessionIDPrefix.MatchString(id) {
			show(title, "error", "Invalid ID", synopsis)
			return errors.New("invalid session ID")
		}
		query = query.Where("session_id LIKE ?", strings.ToLower(id)+"%")
	} else {
		if !validation.IsValidUsername(username) {
			show(title, "error", "Invalid Username", synopsis)
			return errors.New("invalid username")
		}
		query = query.Where("username = ?", username)
	}
	var matches []models.ActiveSession
	if err := query.Find(&matches).Error; err != nil {
		show(title, "error", "Error", "The session registry is unavailable.")
		return fmt.Errorf("find sessions: %w", err)
	}
	if len(matches) == 0 {
		show(title, "error", "Not Found", "No matching active session.")
		return errors.New("no matching active session")
	}
	if id != "" && len(matches) > 1 {
		show(title, "error", "Ambiguous ID", "Several sessions match; give a longer ID.")
		return errors.New("ambiguous session ID")
	}
	for _, s := range matches {
		if err := db.Model(&models.ActiveSession{}).Where("session_id = ?", s.SessionID).UpdateColumn("kill_requested_by", u.Username).Error; err != nil {
			show(title, "error", "Error", "The stop request could not be saved.")
			return fmt.Errorf("request session stop: %w", err)
		}
		log.Warn("session_kill_requested", slog.String("actor", u.Username), slog.String("target_user", s.Username),
			slog.String("target_session_id", s.SessionID), slog.String("target_instance_id", s.InstanceID))
	}
	messages := []string{fmt.Sprintf("%d session(s) will stop within a few seconds.", len(matches))}
	for _, s := range matches {
		if silent(s) {
			messages = append(messages, fmt.Sprintf("Instance %s sent no recent heartbeat for %s: it may be down or already gone.", s.InstanceID, s.SessionID))
		}
	}
	show(title, "success", "Requested", messages...)
	return nil
}
