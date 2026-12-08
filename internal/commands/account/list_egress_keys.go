package account

import (
	"bytes"
	"flag"
	"fmt"
	"strings"

	"goBastion/internal/commands/cmdhelper"
	"goBastion/internal/models"
	"goBastion/internal/utils"
	"goBastion/internal/utils/console"

	"gorm.io/gorm"
)

// ListEgressKeys lists all egress SSH keys for a user.
func ListEgressKeys(db *gorm.DB, currentUser *models.User, args []string) error {
	fs := flag.NewFlagSet("accountListEgressKeys", flag.ContinueOnError)
	var username string
	fs.StringVar(&username, "user", "", "Username to list egress keys")
	var flagOutput bytes.Buffer
	fs.SetOutput(&flagOutput)

	if err := cmdhelper.Parse(fs, args); err != nil {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Egress Keys List",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Usage Error", Body: []string{"Usage: accountListEgressKeys --user <username>"}}},
		})
		return err
	}
	if strings.TrimSpace(username) == "" {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Egress Keys List",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Usage", Body: []string{"Usage: accountListEgressKeys --user <username>"}}},
		})
		return fmt.Errorf("missing required argument --user")
	}

	if !currentUser.CanDo(db, "accountListEgressKeys", username) {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Egress Keys List",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Access Denied", Body: []string{"You do not have permission to view egress keys for this account."}}},
		})
		return fmt.Errorf("access denied")
	}

	var targetUser models.User
	if err := db.Where("username = ?", username).First(&targetUser).Error; err != nil {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Egress Keys List",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Not Found", Body: []string{fmt.Sprintf("User '%s' not found. Check spelling or run accountList.", username)}}},
		})
		return err
	}

	var egressKeys []models.SelfEgressKey
	if err := db.Where("user_id = ?", targetUser.ID).Find(&egressKeys).Error; err != nil {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Egress Keys List",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Error", Body: []string{"Failed to fetch egress keys."}}},
		})
		return err
	}

	if len(egressKeys) == 0 {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Egress Keys List",
			BlockType: "info",
			Sections:  []console.SectionContent{{SubTitle: "Information", Body: []string{"No egress keys found."}}},
		})
		return nil
	}

	keySections := utils.RenderEgressKeysTable(egressKeys)
	sections := make([]console.SectionContent, len(keySections))
	for i, ks := range keySections {
		sections[i] = console.SectionContent{SubTitle: ks.SubTitle, Body: ks.Body}
	}

	console.DisplayBlock(console.ContentBlock{
		Title:     "Egress Keys List",
		BlockType: "success",
		Sections:  sections,
	})

	return nil
}
