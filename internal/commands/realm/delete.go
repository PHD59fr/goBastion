package realm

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

// Delete removes a realm configuration.
func Delete(db *gorm.DB, currentUser *models.User, args []string) error {
	fs := flag.NewFlagSet("realmDelete", flag.ContinueOnError)
	var realmName string
	fs.StringVar(&realmName, "realm", "", "Realm name")
	var out bytes.Buffer
	fs.SetOutput(&out)
	if err := cmdhelper.Parse(fs, args); err != nil || strings.TrimSpace(realmName) == "" {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Realm Delete",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Usage", Body: []string{"Usage: realmDelete --realm <name>"}}},
		})
		if err != nil {
			return err
		}
		return fmt.Errorf("missing required arguments")
	}

	if !currentUser.CanDo(db, "realmDelete", "") {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Realm Delete",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Access Denied", Body: []string{"You do not have permission to delete realms."}}},
		})
		return fmt.Errorf("access denied for %s", currentUser.Username)
	}

	res := db.Where("name = ?", strings.ToLower(strings.TrimSpace(realmName))).Delete(&models.Realm{})
	if res.Error != nil || res.RowsAffected == 0 {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Realm Delete",
			BlockType: "error",
			Sections:  []console.SectionContent{{SubTitle: "Error", Body: []string{fmt.Sprintf("Realm '%s' not found.", realmName)}}},
		})
		if res.Error != nil {
			return res.Error
		}
		return fmt.Errorf("realm %q not found", strings.ToLower(strings.TrimSpace(realmName)))
	}

	console.DisplayBlock(console.ContentBlock{
		Title:     "Realm Delete",
		BlockType: "success",
		Sections:  []console.SectionContent{{SubTitle: "Success", Body: []string{fmt.Sprintf("Realm '%s' removed.", realmName)}}},
	})
	return nil
}
