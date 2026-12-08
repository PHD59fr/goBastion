package group

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"net"
	"strconv"
	"time"

	"goBastion/internal/commands/cmdhelper"
	"goBastion/internal/config"
	"goBastion/internal/models"
	"goBastion/internal/utils/console"
	"goBastion/internal/utils/validation"

	"gorm.io/gorm"
)

// AddAccess adds an SSH access entry to a group.
func AddAccess(db *gorm.DB, currentUser *models.User, args []string) error {
	fs := flag.NewFlagSet("groupAddAccess", flag.ContinueOnError)
	var groupName, server, username, comment, allowedFrom, protocol string
	var port int64
	var ttlDays int
	var force bool
	fs.StringVar(&groupName, "group", "", "Group name")
	fs.StringVar(&server, "server", "", "Server to add access for")
	fs.Int64Var(&port, "port", 22, "Port number")
	fs.StringVar(&username, "username", "", "Connection username")
	fs.StringVar(&comment, "comment", "", "Comment")
	fs.StringVar(&allowedFrom, "from", "", "Allowed source CIDRs (comma-separated)")
	fs.IntVar(&ttlDays, "ttl", 0, "Access expiry in days (0 = never, must be positive if set)")
	fs.StringVar(&protocol, "protocol", "ssh", "Protocol restriction: ssh (all), scpupload, scpdownload, sftp, rsync")
	fs.BoolVar(&force, "force", false, "Skip TCP connectivity check")
	var flagOutput bytes.Buffer
	fs.SetOutput(&flagOutput)

	if err := cmdhelper.Parse(fs, args); err != nil || groupName == "" || server == "" || username == "" {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Add Group Access",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Usage", Body: []string{"Usage: groupAddAccess --group <groupName> --server <server> --port <port> --username <username> [--comment <comment>] [--from <CIDRs>] [--ttl <days>] [--protocol ssh|scpupload|scpdownload|sftp|rsync] [--force]"}}},
		})
		return fmt.Errorf("missing required arguments")
	}

	if !validation.IsValidHost(server) {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Add Group Access",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Invalid Server", Body: []string{"Server hostname/IP contains invalid characters (e.g., '@')."}}},
		})
		return fmt.Errorf("invalid server: %s", server)
	}
	if !validation.IsValidPort(port) {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Add Group Access",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Invalid Port", Body: []string{"Port must be between 1 and 65535"}}},
		})
		return fmt.Errorf("invalid port: %d", port)
	}
	if !validation.IsValidCIDRs(allowedFrom) {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Add Group Access",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Invalid CIDRs", Body: []string{"--from must be a comma-separated list of valid CIDR notation (e.g. 10.0.0.0/8,192.168.1.0/24)"}}},
		})
		return fmt.Errorf("invalid CIDRs: %s", allowedFrom)
	}

	// Authorization must precede any side-effect (the TCP connectivity probe
	// below opens an outbound connection to the target). Checking permissions
	// first prevents unprivileged authenticated users from triggering
	// internal-network probes.
	if !currentUser.CanDo(db, "groupAddAccess", groupName) {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Add Group Access",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Access Denied", Body: []string{"You do not have permission to add access for this group."}}},
		})
		return fmt.Errorf("access denied for %s", currentUser.Username)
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
					Title:     "Add Group Access",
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
				Title:     "Add Group Access",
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

	if !validation.IsValidProtocol(protocol) {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Add Group Access",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Invalid Protocol", Body: []string{"Protocol must be one of: ssh, scpupload, scpdownload, sftp, rsync"}}},
		})
		return fmt.Errorf("invalid protocol: %s", protocol)
	}
	// Validate TTL - must be zero (never) or positive
	if ttlDays < 0 {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Add Group Access",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Invalid TTL", Body: []string{"TTL must be zero (never) or a positive number of days"}}},
		})
		return fmt.Errorf("invalid TTL: %d", ttlDays)
	}

	var group models.Group
	if err := db.Where("name = ?", groupName).First(&group).Error; err != nil {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Add Group Access",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Not Found", Body: []string{fmt.Sprintf("Group '%s' not found. Check spelling or run groupList.", groupName)}}},
		})
		return err
	}

	var existingAccess models.GroupAccess
	if err := db.Where("group_id = ? AND server IN ? AND port = ? AND username = ?", group.ID, validation.HostReferences(server), port, username).First(&existingAccess).Error; err == nil {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Add Group Access",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Error", Body: []string{"Access already exists for this group with the given server, port, and username."}}},
		})
		return fmt.Errorf("group access already exists for %s@%s:%d in group %q", username, server, port, groupName)
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Add Group Access",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Database Error", Body: []string{"Database error while checking for existing access. Please try again."}}},
		})
		return fmt.Errorf("database error: %v", err)
	}

	access := models.GroupAccess{
		GroupID:     group.ID,
		Server:      server,
		Port:        port,
		Username:    username,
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
			Title:     "Add Group Access",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Database Error", Body: []string{"Failed to create group access."}}},
		})
		return err
	}

	console.DisplayBlock(console.ContentBlock{
		Title:     "Add Group Access",
		BlockType: "success",
		Sections:  []console.SectionContent{{SubTitle: "Success", Body: []string{fmt.Sprintf("Group access added for group '%s'.", groupName)}}},
	})
	return nil
}
