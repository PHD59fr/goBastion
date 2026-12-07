package group

import (
	"strings"
	"testing"

	"goBastion/internal/models"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// A revocation that removes nothing must not report success to scripts or audit.
func TestGroupRevocationOfUnknownGrantReturnsError(t *testing.T) {
	db := newTestDB(t)
	if err := db.AutoMigrate(&models.GroupDBAccess{}, &models.GroupGuestDBAccess{}, &models.GroupGuestAccess{}); err != nil {
		t.Fatal(err)
	}
	admin := newAdminUser(t, db, "admin")
	member := newRegularUser(t, db, "guest")
	g := models.Group{Name: "ops"}
	if err := db.Create(&g).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&models.UserGroup{UserID: member.ID, GroupID: g.ID, Role: models.GroupRoleGuest}).Error; err != nil {
		t.Fatal(err)
	}
	id := uuid.NewString()
	for name, run := range map[string]func(*gorm.DB, *models.User) error{
		"ssh": func(db *gorm.DB, u *models.User) error {
			return DelAccess(db, u, []string{"--group", "ops", "--access", id})
		},
		"db": func(db *gorm.DB, u *models.User) error {
			return DelDBAccess(db, u, []string{"--group", "ops", "--id", id})
		},
		"guest ssh": func(db *gorm.DB, u *models.User) error {
			return DelGuestAccess(db, u, []string{"--group", "ops", "--account", "guest"})
		},
		"guest db": func(db *gorm.DB, u *models.User) error {
			return DelGuestDBAccess(db, u, []string{"--group", "ops", "--account", "guest"})
		},
	} {
		t.Run(name, func(t *testing.T) {
			var err error
			captureStdout(t, func() { err = run(db, admin) })
			if err == nil || !strings.Contains(err.Error(), "not found") {
				t.Fatalf("revoking a missing grant: err=%v", err)
			}
		})
	}
}
