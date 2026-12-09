package group

import (
	"bytes"
	"flag"
	"fmt"
	"strings"

	"goBastion/internal/commands/cmdhelper"
	"goBastion/internal/models"
	"goBastion/internal/utils/console"

	"gorm.io/gorm"
)

// DelDBAlias removes a database alias from a group.
func DelDBAlias(db *gorm.DB, currentUser *models.User, args []string) error {
	fs := flag.NewFlagSet("groupDelDBAlias", flag.ContinueOnError)
	var groupName, aliasID string
	fs.StringVar(&groupName, "group", "", "Group name")
	fs.StringVar(&aliasID, "id", "", "Alias ID")
	var flagOutput bytes.Buffer
	fs.SetOutput(&flagOutput)

	if err := cmdhelper.Parse(fs, args); err != nil || strings.TrimSpace(groupName) == "" || strings.TrimSpace(aliasID) == "" {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Delete Group DB Alias",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Usage", Body: []string{"Usage: groupDelDBAlias --group <group_name> --id <ID or 8+ char prefix>"}}},
		})
		if err != nil {
			return err
		}
		return fmt.Errorf("invalid or missing arguments")
	}

	if !currentUser.CanDo(db, "groupDelDBAlias", groupName) {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Delete Group DB Alias",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Access Denied", Body: []string{"You do not have permission to delete aliases for this group."}}},
		})
		return fmt.Errorf("access denied for %s", currentUser.Username)
	}

	var group models.Group
	if err := db.Where("name = ?", groupName).First(&group).Error; err != nil {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Delete Group DB Alias",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Not Found", Body: []string{fmt.Sprintf("Group '%s' not found. Check spelling or run groupList.", groupName)}}},
		})
		return err
	}

	parsedID, err := cmdhelper.ResolveID(db.Model(&models.DatabaseAlias{}).Where("group_id = ?", group.ID), aliasID)
	if err != nil {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Delete Group DB Alias",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "ID", Body: []string{cmdhelper.IDMessage(err)}}},
		})
		return err
	}

	var alias models.DatabaseAlias
	if err := db.Where("id = ? AND group_id = ?", parsedID, group.ID).First(&alias).Error; err != nil {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Delete Group DB Alias",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Not Found", Body: []string{"No alias found with the given ID for the current group."}}},
		})
		return err
	}

	if err := db.Delete(&alias).Error; err != nil {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Delete Group DB Alias",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Database Error", Body: []string{"Error deleting alias."}}},
		})
		return err
	}

	console.DisplayBlock(console.ContentBlock{
		Title:     "Delete Group DB Alias",
		BlockType: "success",
		Sections:  []console.SectionContent{{SubTitle: "Success", Body: []string{"Alias deleted successfully."}}},
	})
	return nil
}
