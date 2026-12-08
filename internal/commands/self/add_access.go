package self

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"goBastion/internal/commands/cmdhelper"
	"goBastion/internal/config"
	"goBastion/internal/models"
	"goBastion/internal/utils/console"
	"goBastion/internal/utils/validation"

	"gorm.io/gorm"
)

// AddAccess adds a personal SSH access entry for the current user.
func AddAccess(db *gorm.DB, user *models.User, args []string) error {

	fs := flag.NewFlagSet("selfAddAccess", flag.ContinueOnError)
	var server, username, comment, allowedFrom, protocol string
	var port int64
	var ttlDays int
	var force bool
	fs.StringVar(&server, "server", "", "Server name")
	fs.StringVar(&username, "username", "", "SSH username")
	fs.Int64Var(&port, "port", 22, "Port number")
	fs.StringVar(&comment, "comment", "", "Comment")
	fs.StringVar(&allowedFrom, "from", "", "Allowed source CIDRs (comma-separated, e.g. 10.0.0.0/8,192.168.1.0/24)")
	fs.IntVar(&ttlDays, "ttl", 0, "Access expiry in days (0 = never, must be positive if set)")
	fs.StringVar(&protocol, "protocol", "ssh", "Protocol restriction: ssh (all), scpupload, scpdownload, sftp, rsync")
	fs.BoolVar(&force, "force", false, "Skip TCP connectivity check")
	if err := cmdhelper.Parse(fs, args); err != nil {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Add Personal Access",
			BlockType: "error",
			Sections: []console.SectionContent{
				{SubTitle: "Usage Error", Body: []string{"Usage: selfAddAccess --server <server> --username <username> --port <port> [--comment <comment>] [--from <CIDRs>] [--ttl <days>] [--protocol ssh|scpupload|scpdownload|sftp|rsync]"}},
			},
		})
		return err
	}
	if strings.TrimSpace(server) == "" || strings.TrimSpace(username) == "" || port <= 0 {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Add Personal Access",
			BlockType: "error",
			Sections: []console.SectionContent{
				{SubTitle: "Usage", Body: []string{"selfAddAccess --server <server> --username <username> --port <port> [--comment <comment>] [--from <CIDRs>] [--ttl <days>] [--protocol ssh|scpupload|scpdownload|sftp|rsync] [--force]"}},
			},
		})
		return fmt.Errorf("missing required arguments")
	}
	if !validation.IsValidProtocol(protocol) {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Add Personal Access",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Invalid Protocol", Body: []string{"Protocol must be one of: ssh, scpupload, scpdownload, sftp, rsync"}}},
		})
		return fmt.Errorf("invalid protocol: %s", protocol)
	}
	// Validate TTL - must be zero (never) or positive
	if ttlDays < 0 {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Add Personal Access",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Invalid TTL", Body: []string{"TTL must be zero (never) or a positive number of days"}}},
		})
		return fmt.Errorf("invalid TTL: %d", ttlDays)
	}
	// Validate server host
	if !validation.IsValidHost(server) {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Add Personal Access",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Invalid Server", Body: []string{"Server hostname/IP contains invalid characters (e.g., '@')."}}},
		})
		return fmt.Errorf("invalid server: %s", server)
	}
	// Validate port range
	if !validation.IsValidPort(port) {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Add Personal Access",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Invalid Port", Body: []string{"Port must be between 1 and 65535"}}},
		})
		return fmt.Errorf("invalid port: %d", port)
	}
	// Validate CIDRs
	if !validation.IsValidCIDRs(allowedFrom) {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Add Personal Access",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Invalid CIDRs", Body: []string{"--from must be a comma-separated list of valid CIDR notation (e.g. 10.0.0.0/8,192.168.1.0/24)"}}},
		})
		return fmt.Errorf("invalid CIDRs: %s", allowedFrom)
	}

	// Check TCP connectivity to server:port with 5s timeout (skip if --force).
	// A failed connectivity check is a warning only — it must not block access creation.
	// Network reachability can change after the access entry is saved.
	// Restrict active checks to private/reserved targets to avoid scanner-like behavior.
	if !force {
		addr := net.JoinHostPort(validation.UnbracketHost(server), strconv.FormatInt(port, 10))
		shouldCheck := validation.IsPrivateOrReservedTarget(server)
		if shouldCheck {
			conn, err := net.DialTimeout("tcp", addr, time.Duration(config.Get().Proxy.TCPConnectTimeout))
			if err != nil {
				console.DisplayBlock(console.ContentBlock{
					Title:     "Add Personal Access",
					BlockType: "warning",
					Sections: []console.SectionContent{{
						SubTitle: "Connectivity Warning",
						Body: []string{
							fmt.Sprintf("Could not reach %s over TCP: %v", addr, err),
							"The access entry was saved anyway. Verify the target is reachable before connecting.",
							"Use --force to suppress this check.",
						},
					}},
				})
			} else {
				_ = conn.Close()
			}
		} else {
			console.DisplayBlock(console.ContentBlock{
				Title:     "Add Personal Access",
				BlockType: "info",
				Sections: []console.SectionContent{{
					SubTitle: "Connectivity Check Skipped",
					Body: []string{
						fmt.Sprintf("Active connectivity check skipped for non-private target: %s", addr),
						"Only private/reserved targets are probed by default.",
					},
				}},
			})
		}
	}

	var existingAccess models.SelfAccess
	result := db.Where("user_id = ? AND server IN ? AND username = ? AND port = ?", user.ID, validation.HostReferences(server), username, port).First(&existingAccess)
	if result.Error == nil {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Add Personal Access",
			BlockType: "error",
			Sections: []console.SectionContent{
				{SubTitle: "Error", Body: []string{"Access already exists for this server with the given username and port."}},
			},
		})
		return fmt.Errorf("personal access already exists for %s@%s:%d", username, server, port)
	} else if !errors.Is(result.Error, gorm.ErrRecordNotFound) {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Add Personal Access",
			BlockType: "error",
			Sections: []console.SectionContent{
				{SubTitle: "Error", Body: []string{"Database error while checking for existing access. Please try again."}},
			},
		})
		return fmt.Errorf("database error: %v", result.Error)
	}
	access := models.SelfAccess{
		UserID:      user.ID,
		Server:      server,
		Username:    username,
		Port:        port,
		Comment:     comment,
		AllowedFrom: allowedFrom,
		Protocol:    protocol,
	}
	if ttlDays > 0 {
		t := time.Now().AddDate(0, 0, ttlDays)
		access.ExpiresAt = &t
	}
	if err := db.Create(&access).Error; err != nil {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Add Personal Access",
			BlockType: "error",
			Sections: []console.SectionContent{
				{SubTitle: "Error", Body: []string{"Failed to add personal access. Please contact admin."}},
			},
		})
		return fmt.Errorf("error adding personal access: %w", err)
	}
	console.DisplayBlock(console.ContentBlock{
		Title:     "Add Personal Access",
		BlockType: "success",
		Sections: []console.SectionContent{
			{SubTitle: "Success", Body: []string{"Personal access added successfully."}},
		},
	})
	return nil
}
