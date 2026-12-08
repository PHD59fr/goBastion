package registry_test

import (
	"io"
	"log/slog"
	"testing"

	"goBastion/internal/commands/registry"
	internaldb "goBastion/internal/db"
	"goBastion/internal/models"
	"goBastion/internal/osadapter"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func commandFixture(t *testing.T, name string) (*gorm.DB, *models.User) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+name+"?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(internaldb.ManagedModelsInDependencyOrder()...); err != nil {
		t.Fatal(err)
	}
	admin := &models.User{Username: "zzadmin", Role: models.RoleAdmin, Enabled: true}
	if err := db.Create(admin).Error; err != nil {
		t.Fatal(err)
	}
	return db, admin
}

func runCommand(t *testing.T, db *gorm.DB, u *models.User, name string, args ...string) error {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, c := range registry.BuildRegistry(db, u, log, osadapter.NewMockAdapter(), args, func() {}) {
		if c.Name == name {
			return c.Handler()
		}
	}
	t.Fatalf("unknown command %s", name)
	return nil
}

// A stray word makes the flag package ignore every option that follows it.
func TestCommandsRefuseStrayArguments(t *testing.T) {
	db, admin := commandFixture(t, "stray_arguments")
	for _, c := range registry.BuildRegistry(db, admin, slog.Default(), osadapter.NewMockAdapter(), nil, func() {}) {
		// The PIV command takes the public key as its last, unnamed argument.
		if len(c.Args) == 0 || c.Name == "selfAddIngressKeyPIV" {
			continue
		}
		if err := runCommand(t, db, admin, c.Name, "stray"); err == nil {
			t.Errorf("%s accepted a stray argument", c.Name)
		}
	}
	err := runCommand(t, db, admin, "selfAddAccess", "--server", "192.0.2.1", "--username", "u", "--port", "22", "--force", "stray", "--ttl", "1")
	var count int64
	db.Model(&models.SelfAccess{}).Count(&count)
	if err == nil || count != 0 {
		t.Fatalf("access created without its expiry: err=%v count=%d", err, count)
	}
}

// Help and autocomplete must not advertise an option the command refuses.
func TestDeclaredOptionsAreAccepted(t *testing.T) {
	db, admin := commandFixture(t, "declared_options")
	specs := registry.BuildRegistry(db, admin, slog.Default(), osadapter.NewMockAdapter(), nil, func() {})
	for _, c := range specs {
		for _, a := range c.Args {
			// "stray" stops execution right after parsing, so nothing runs.
			args := []string{a.Name + "=1", "stray"}
			err := runCommand(t, db, admin, c.Name, args...)
			if err != nil && err.Error() == "flag provided but not defined: -"+a.Name[2:] {
				t.Errorf("%s declares unknown option %s", c.Name, a.Name)
			}
		}
	}
}

func TestOwnersAreManagedByOwnersOnly(t *testing.T) {
	db, admin := commandFixture(t, "owner_management")
	user := func(name string) *models.User {
		u := &models.User{Username: name, Role: models.RoleUser, Enabled: true}
		if err := db.Create(u).Error; err != nil {
			t.Fatal(err)
		}
		return u
	}
	owner, second, keeper := user("zzowner"), user("zzsecond"), user("zzkeeper")
	user("zzfriend")
	group := &models.Group{Name: "ops"}
	if err := db.Create(group).Error; err != nil {
		t.Fatal(err)
	}
	for u, role := range map[*models.User]string{owner: models.GroupRoleOwner, second: models.GroupRoleOwner, keeper: models.GroupRoleACLKeeper} {
		if err := db.Create(&models.UserGroup{UserID: u.ID, GroupID: group.ID, Role: role}).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := runCommand(t, db, keeper, "groupAddMember", "--group", "ops", "--user", "zzfriend", "--role", "owner"); err == nil {
		t.Fatal("an aclkeeper added an owner")
	}
	if err := runCommand(t, db, keeper, "groupDelMember", "--group", "ops", "--user", "zzsecond"); err == nil {
		t.Fatal("an aclkeeper removed an owner")
	}
	if err := runCommand(t, db, keeper, "groupAddMember", "--group", "ops", "--user", "zzfriend", "--role", "member"); err != nil {
		t.Fatalf("an aclkeeper can still add members: %v", err)
	}
	if err := runCommand(t, db, owner, "groupDelMember", "--group", "ops", "--user", "zzsecond"); err != nil {
		t.Fatalf("an owner removes an owner: %v", err)
	}
	if err := runCommand(t, db, admin, "groupAddMember", "--group", "ops", "--user", "zzsecond", "--role", "owner"); err != nil {
		t.Fatalf("an administrator adds an owner: %v", err)
	}
}

func TestRemovingNothingFails(t *testing.T) {
	db, admin := commandFixture(t, "removing_nothing")
	if err := runCommand(t, db, admin, "selfDelIngressKey", "--id", "9b2f6b1e-0000-4000-8000-000000000000"); err == nil {
		t.Fatal("unknown ingress key reported as deleted")
	}
	if err := runCommand(t, db, admin, "selfRemoveHostFromKnownHosts", "--host", "192.0.2.9"); err == nil {
		t.Fatal("unknown host reported as removed")
	}
}
