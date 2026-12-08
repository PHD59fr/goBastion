package account

import (
	"bytes"
	"flag"
	"fmt"
	"strings"

	"goBastion/internal/commands/cmdhelper"
	"goBastion/internal/models"
	"goBastion/internal/utils/console"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// DelAccess removes a personal SSH access entry by ID.
func DelAccess(db *gorm.DB, currentUser *models.User, args []string) error {
	fs := flag.NewFlagSet("accountDelAccess", flag.ContinueOnError)
	var accessID string
	fs.StringVar(&accessID, "access", "", "Access ID to remove")
	fs.StringVar(&accessID, "id", "", "Same as --access")
	var flagOutput bytes.Buffer
	fs.SetOutput(&flagOutput)

	if err := cmdhelper.Parse(fs, args); err != nil {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Delete Personal Access",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Usage Error", Body: []string{"Usage: accountDelAccess --id <access_id>"}}},
		})
		return err
	}

	if strings.TrimSpace(accessID) == "" {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Delete Personal Access",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Usage", Body: []string{"Usage: accountDelAccess --id <access_id>"}}},
		})
		return fmt.Errorf("access ID is required")
	}

	if !currentUser.CanDo(db, "accountDelAccess", "") {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Delete Personal Access",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Access Denied", Body: []string{"You do not have permission to delete personal access."}}},
		})
		return fmt.Errorf("access denied for %s", currentUser.Username)
	}

	// Validate access ID format
	if _, err := uuid.Parse(accessID); err != nil {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Delete Personal Access",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Invalid ID", Body: []string{"Invalid access ID format."}}},
		})
		return fmt.Errorf("invalid access ID: %w", err)
	}

	// For non-admin users, verify the access belongs to them before deleting.
	if !currentUser.IsAdmin() {
		var access models.SelfAccess
		if err := db.Where("id = ? AND user_id = ?", accessID, currentUser.ID).First(&access).Error; err != nil {
			console.DisplayBlock(console.ContentBlock{
				Title:     "Delete Personal Access",
				BlockType: "error",
				Sections:  []console.SectionContent{{SubTitle: "Not Found", Body: []string{"Access entry not found or does not belong to you."}}},
			})
			return fmt.Errorf("access entry not found or does not belong to user: %w", err)
		}
	}

	result := db.Where("id = ?", accessID).Delete(&models.SelfAccess{})
	if result.Error != nil {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Delete Personal Access",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Error", Body: []string{"Failed to delete personal access."}}},
		})
		return result.Error
	}
	if result.RowsAffected == 0 {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Delete Personal Access",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Not Found", Body: []string{"Access entry not found or does not belong to you."}}},
		})
		return fmt.Errorf("access entry not found or does not belong to user")
	}

	console.DisplayBlock(console.ContentBlock{
		Title:     "Delete Personal Access",
		BlockType: "success",
		Sections:  []console.SectionContent{{SubTitle: "Success", Body: []string{"Personal access deleted successfully."}}},
	})

	return nil
}
