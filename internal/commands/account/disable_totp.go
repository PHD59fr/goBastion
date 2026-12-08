package account

import (
	"flag"
	"fmt"
	"log/slog"
	"strings"

	"goBastion/internal/commands/cmdhelper"
	"goBastion/internal/models"
	"goBastion/internal/utils/console"

	"gorm.io/gorm"
)

// DisableTOTP lets an admin force-disable TOTP for a user (e.g. lost phone).
func DisableTOTP(db *gorm.DB, currentUser *models.User, log *slog.Logger, args []string) error {
	fs := flag.NewFlagSet("accountDisableTOTP", flag.ContinueOnError)
	var username string
	fs.StringVar(&username, "user", "", "Username whose TOTP to disable")
	parseErr := cmdhelper.Parse(fs, args)
	if parseErr != nil || strings.TrimSpace(username) == "" {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Account Disable TOTP",
			BlockType: "error",
			Sections: []console.SectionContent{
				{SubTitle: "Usage", Body: []string{"accountDisableTOTP --user <username>"}},
			},
		})
		if parseErr != nil {
			return parseErr
		}
		return fmt.Errorf("username is required")
	}

	if !currentUser.CanDo(db, "accountDisableTOTP", username) {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Account Disable TOTP",
			BlockType: "error",
			Sections: []console.SectionContent{
				{SubTitle: "Access Denied", Body: []string{"You do not have permission to disable TOTP for this account."}},
			},
		})
		return fmt.Errorf("access denied for %s", currentUser.Username)
	}

	var target models.User
	if err := db.Where("username = ?", username).First(&target).Error; err != nil {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Account Disable TOTP",
			BlockType: "error",
			Sections: []console.SectionContent{
				{SubTitle: "Error", Body: []string{"User not found: " + username}},
			},
		})
		return err
	}

	// Update only MFA fields; the account may have been revoked since the read.
	result := db.Model(&models.User{}).Where("id = ?", target.ID).Updates(map[string]any{
		"totp_secret": "", "totp_enabled": false, "backup_codes": "",
	})
	if err := result.Error; err != nil {
		return fmt.Errorf("failed to save: %w", err)
	}
	if result.RowsAffected != 1 {
		return fmt.Errorf("account was removed during MFA reset")
	}

	log.Info("totp_admin_disabled", slog.String("target", username), slog.String("by", currentUser.Username))
	console.DisplayBlock(console.ContentBlock{
		Title:     "Account Disable TOTP",
		BlockType: "success",
		Sections: []console.SectionContent{
			{SubTitle: "Success", Body: []string{"TOTP disabled for " + username}},
		},
	})
	return nil
}
