package self

import (
	"errors"
	"flag"
	"fmt"
	"strings"

	"goBastion/internal/commands/cmdhelper"
	"goBastion/internal/models"
	"goBastion/internal/utils/console"
	"goBastion/internal/utils/validation"

	"gorm.io/gorm"
)

// DelAlias removes a personal alias.
func DelAlias(db *gorm.DB, user *models.User, args []string) error {
	fs := flag.NewFlagSet("selfDelAlias", flag.ContinueOnError)
	var hostID string
	fs.StringVar(&hostID, "id", "", "Alias ID")
	if err := cmdhelper.Parse(fs, args); err != nil {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Delete Personal Alias",
			BlockType: "error",
			Sections: []console.SectionContent{
				{SubTitle: "Usage Error", Body: []string{"Error parsing flags. Usage: selfDelAlias --id <ID or 8+ char prefix>"}},
			},
		})
		return err
	}
	if strings.TrimSpace(hostID) == "" {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Delete Personal Alias",
			BlockType: "error",
			Sections: []console.SectionContent{
				{SubTitle: "Usage", Body: []string{"selfDelAlias --id <ID or 8+ char prefix>"}},
			},
		})
		return fmt.Errorf("missing required arguments")
	}
	parsedID, err := cmdhelper.ResolveID(db.Model(&models.Aliases{}).Where("user_id = ?", user.ID), hostID)
	if err != nil {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Delete Personal Alias",
			BlockType: "error",
			Sections: []console.SectionContent{
				{SubTitle: "ID", Body: []string{cmdhelper.IDMessage(err)}},
			},
		})
		return fmt.Errorf("invalid alias ID format: %w", err)
	}
	var host models.Aliases
	result := db.Where("id = ? AND user_id = ?", parsedID, user.ID).First(&host)
	if errors.Is(result.Error, gorm.ErrRecordNotFound) {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Delete Personal Alias",
			BlockType: "error",
			Sections: []console.SectionContent{
				{SubTitle: "Error", Body: []string{"No alias found for the current user with the given ID."}},
			},
		})
		return fmt.Errorf("personal alias not found for id %s", hostID)
	} else if result.Error != nil {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Delete Personal Alias",
			BlockType: "error",
			Sections: []console.SectionContent{
				{SubTitle: "Error", Body: []string{"Database error while looking up alias. Please try again."}},
			},
		})
		return validation.WrapDBError(result.Error, "database error while looking up alias")
	}
	if err := db.Delete(&host).Error; err != nil {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Delete Personal Alias",
			BlockType: "error",
			Sections: []console.SectionContent{
				{SubTitle: "Error", Body: []string{"Failed to delete alias. Please contact admin."}},
			},
		})
		return fmt.Errorf("error deleting alias: %w", err)
	}
	console.DisplayBlock(console.ContentBlock{
		Title:     "Delete Personal Alias",
		BlockType: "success",
		Sections: []console.SectionContent{
			{SubTitle: "Success", Body: []string{"Alias deleted successfully."}},
		},
	})
	return nil
}
