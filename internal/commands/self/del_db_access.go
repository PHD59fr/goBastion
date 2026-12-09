package self

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"strings"

	"goBastion/internal/commands/cmdhelper"
	"goBastion/internal/models"
	"goBastion/internal/utils/console"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// DelDBAccess removes a personal database access entry for the current user.
func DelDBAccess(db *gorm.DB, user *models.User, args []string) error {
	fs := flag.NewFlagSet("selfDelDBAccess", flag.ContinueOnError)
	var accessID uuid.UUID
	var idErr error
	fs.Func("id", "Access ID", func(s string) error {
		parsedID, err := cmdhelper.ResolveID(db.Model(&models.SelfDBAccess{}).Where("user_id = ?", user.ID), s)
		if err != nil {
			idErr = err
			return fmt.Errorf("invalid access ID format")
		}
		accessID = parsedID
		return nil
	})
	var flagOutput bytes.Buffer
	fs.SetOutput(&flagOutput)
	err := cmdhelper.Parse(fs, args)
	if err != nil {
		if strings.Contains(err.Error(), "invalid access ID format") {
			console.DisplayBlock(console.ContentBlock{
				Title:     "Delete Personal DB Access",
				BlockType: "error",
				Sections: []console.SectionContent{
					{SubTitle: "ID", Body: []string{cmdhelper.IDMessage(idErr)}},
				},
			})
		} else {
			console.DisplayBlock(console.ContentBlock{
				Title:     "Delete Personal DB Access",
				BlockType: "error",
				Sections: []console.SectionContent{
					{SubTitle: "Usage Error", Body: []string{"Error parsing flags. Usage: selfDelDBAccess --id <ID or 8+ char prefix>"}},
				},
			})
		}
		return err
	}
	if accessID == uuid.Nil {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Delete Personal DB Access",
			BlockType: "error",
			Sections: []console.SectionContent{
				{SubTitle: "Usage", Body: []string{"selfDelDBAccess --id <ID or 8+ char prefix>"}},
			},
		})
		return fmt.Errorf("access ID is required")
	}
	var access models.SelfDBAccess
	result := db.Where("id = ? AND user_id = ?", accessID, user.ID).First(&access)
	if errors.Is(result.Error, gorm.ErrRecordNotFound) {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Delete Personal DB Access",
			BlockType: "error",
			Sections: []console.SectionContent{
				{SubTitle: "Error", Body: []string{"No such access found."}},
			},
		})
		return fmt.Errorf("personal DB access not found")
	} else if result.Error != nil {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Delete Personal DB Access",
			BlockType: "error",
			Sections: []console.SectionContent{
				{SubTitle: "Error", Body: []string{"Database error while looking up access entry. Please try again."}},
			},
		})
		return fmt.Errorf("database error: %w", result.Error)
	}
	if err := db.Delete(&access).Error; err != nil {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Delete Personal DB Access",
			BlockType: "error",
			Sections: []console.SectionContent{
				{SubTitle: "Error", Body: []string{"Failed to delete personal DB access. Please contact admin."}},
			},
		})
		return fmt.Errorf("error deleting personal DB access: %w", err)
	}
	console.DisplayBlock(console.ContentBlock{
		Title:     "Delete Personal DB Access",
		BlockType: "success",
		Sections: []console.SectionContent{
			{SubTitle: "Success", Body: []string{"Personal DB access deleted successfully."}},
		},
	})
	return nil
}
