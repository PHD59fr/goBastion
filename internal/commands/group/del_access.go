package group

import (
	"bytes"
	"flag"
	"fmt"

	"goBastion/internal/commands/cmdhelper"
	"goBastion/internal/models"
	"goBastion/internal/utils/console"

	"gorm.io/gorm"
)

// DelAccess removes an SSH access entry from a group.
func DelAccess(db *gorm.DB, currentUser *models.User, args []string) error {
	fs := flag.NewFlagSet("groupDelAccess", flag.ContinueOnError)
	var groupName, accessIDStr string
	fs.StringVar(&groupName, "group", "", "Group name")
	fs.StringVar(&accessIDStr, "access", "", "Access ID to remove")
	fs.StringVar(&accessIDStr, "id", "", "Same as --access")
	var flagOutput bytes.Buffer
	fs.SetOutput(&flagOutput)

	if err := cmdhelper.Parse(fs, args); err != nil || groupName == "" || accessIDStr == "" {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Delete Group Access",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Usage", Body: []string{"Usage: groupDelAccess --group <groupName> --id <ID or 8+ char prefix>"}}},
		})
		if err != nil {
			return err
		}
		return fmt.Errorf("invalid or missing arguments")
	}

	if !currentUser.CanDo(db, "groupDelAccess", groupName) {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Delete Group Access",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Access Denied", Body: []string{"You do not have permission to delete access for this group."}}},
		})
		return fmt.Errorf("access denied for %s", currentUser.Username)
	}

	var group models.Group
	if err := db.Where("name = ?", groupName).First(&group).Error; err != nil {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Delete Group Access",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Not Found", Body: []string{fmt.Sprintf("Group '%s' not found. Check spelling or run groupList.", groupName)}}},
		})
		return err
	}

	accessID, err := cmdhelper.ResolveID(db.Model(&models.GroupAccess{}).Where("group_id = ?", group.ID), accessIDStr)
	if err != nil {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Delete Group Access",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "ID", Body: []string{cmdhelper.IDMessage(err)}}},
		})
		return err
	}

	result := db.Where("id = ? AND group_id = ?", accessID, group.ID).Delete(&models.GroupAccess{})
	if result.Error != nil {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Delete Group Access",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Database Error", Body: []string{"Error deleting group access."}}},
		})
		return result.Error
	}
	if result.RowsAffected == 0 {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Delete Group Access",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Not Found", Body: []string{"Access entry not found or does not belong to this group."}}},
		})
		return fmt.Errorf("group access not found")
	}

	console.DisplayBlock(console.ContentBlock{
		Title:     "Delete Group Access",
		BlockType: "success",
		Sections:  []console.SectionContent{{SubTitle: "Success", Body: []string{fmt.Sprintf("Group access removed for group '%s'.", groupName)}}},
	})
	return nil
}
