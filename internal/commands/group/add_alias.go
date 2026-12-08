package group

import (
	"bytes"
	"flag"
	"fmt"
	"strings"

	"goBastion/internal/commands/cmdhelper"
	"goBastion/internal/models"
	"goBastion/internal/utils/console"
	"goBastion/internal/utils/validation"

	"gorm.io/gorm"
)

// AddAlias creates an alias for a group access target.
func AddAlias(db *gorm.DB, currentUser *models.User, args []string) error {
	fs := flag.NewFlagSet("groupAddAlias", flag.ContinueOnError)
	var groupName, alias, hostname string
	fs.StringVar(&groupName, "group", "", "Group name")
	fs.StringVar(&alias, "alias", "", "Alias")
	fs.StringVar(&hostname, "hostname", "", "Host name")
	var flagOutput bytes.Buffer
	fs.SetOutput(&flagOutput)

	if err := cmdhelper.Parse(fs, args); err != nil || strings.TrimSpace(groupName) == "" || strings.TrimSpace(alias) == "" || strings.TrimSpace(hostname) == "" {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Add Group Alias",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Usage", Body: []string{"Usage: groupAddAlias --group <group_name> --alias <alias> --hostname <host_name>"}}},
		})
		if err != nil {
			return err
		}
		return fmt.Errorf("invalid or missing arguments")
	}

	if !currentUser.CanDo(db, "groupAddAlias", groupName) {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Add Group Alias",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Access Denied", Body: []string{"You do not have permission to add aliases for this group."}}},
		})
		return fmt.Errorf("access denied for %s", currentUser.Username)
	}

	var group models.Group
	if err := db.Where("name = ?", groupName).First(&group).Error; err != nil {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Add Group Alias",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Not Found", Body: []string{fmt.Sprintf("Group '%s' not found. Check spelling or run groupList.", groupName)}}},
		})
		return err
	}

	if !validation.IsValidHost(hostname) {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Add Group Alias",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Invalid Hostname", Body: []string{"Hostname contains invalid characters."}}},
		})
		return fmt.Errorf("invalid hostname: %s", hostname)
	}
	var existing models.Aliases
	if err := db.Where("LOWER(resolve_from) = ? AND group_id = ? AND deleted_at IS NULL", strings.ToLower(alias), group.ID).First(&existing).Error; err == nil {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Add Group Alias",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Duplicate", Body: []string{"An alias with this name already exists for this group."}}},
		})
		return fmt.Errorf("group alias %q already exists in group %q", alias, groupName)
	}

	newHost := models.Aliases{
		ResolveFrom: alias,
		Host:        hostname,
		GroupID:     &group.ID,
		UserID:      nil,
	}

	if err := db.Create(&newHost).Error; err != nil {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Add Group Alias",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Database Error", Body: []string{"Error adding alias."}}},
		})
		if validation.IsDuplicateKeyError(err) {
			return fmt.Errorf("group alias %q already exists in group %q", alias, groupName)
		}
		return err
	}

	console.DisplayBlock(console.ContentBlock{
		Title:     "Add Group Alias",
		BlockType: "success",
		Sections:  []console.SectionContent{{SubTitle: "Success", Body: []string{"Alias added successfully."}}},
	})
	return nil
}
