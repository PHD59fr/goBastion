package dbConnector

import (
	"context"
	"goBastion/internal/utils/cryptokey"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"goBastion/internal/config"
	"goBastion/internal/models"
	"goBastion/internal/utils"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

func TestConnectionMessageShowsSelectedAccessSource(t *testing.T) {
	for _, source := range []string{"group-PLEX", "account-alice", "guest-group-PLEX", "admin-override", ""} {
		t.Run(source, func(t *testing.T) {
			access := models.DBAccessRight{Source: source, Host: "db.example", Port: 3306,
				Protocol: "mysql", Username: "reader", Database: "app", Password: "DO_NOT_DISPLAY"}
			message := connectionMessage(models.User{Username: "alice"}, access)
			if !strings.Contains(message, "reader@db.example:3306/app (mysql)") {
				t.Fatalf("connection target missing: %q", message)
			}
			if source != "" && !strings.Contains(message, "Authenticating ...\n- "+utils.BgGreenB(source)+"\n") {
				t.Fatalf("selected source missing: %q", message)
			}
			if source == "" && strings.Contains(message, "Authenticating ...") {
				t.Fatalf("empty source displayed: %q", message)
			}
			if strings.Contains(message, access.Password) {
				t.Fatal("connection message exposes the database password")
			}
		})
	}
}

func TestParseIPv6DBTarget(t *testing.T) {
	for _, tc := range []struct {
		target, user, host, protocol string
		port                         int64
	}{
		{"2001:db8::1", "", "2001:db8::1", "", 0},
		{"dbuser@2001:db8::1", "dbuser", "2001:db8::1", "", 0},
		{"[2001:db8::1]", "", "2001:db8::1", "", 0},
		{"[2001:db8::1]:5432", "", "2001:db8::1", "", 5432},
		{"dbuser@[2001:db8::1]:5432:postgres", "dbuser", "2001:db8::1", "postgres", 5432},
	} {
		t.Run(tc.target, func(t *testing.T) {
			user, host, port, protocol, database := parseDBTarget(tc.target, []string{"--dbname", "app"})
			if user != tc.user || host != tc.host || port != tc.port || protocol != tc.protocol || database != "app" {
				t.Fatalf("got (%q, %q, %d, %q, %q)", user, host, port, protocol, database)
			}
		})
	}
}

func TestResolveIPv6DBTargetAndAlias(t *testing.T) {
	for _, stored := range []string{"2001:db8::1", "[2001:db8::1]"} {
		t.Run(stored, func(t *testing.T) {
			db := newAliasTestDB(t)
			user := models.User{Username: "alice", Role: models.RoleUser, Enabled: true}
			if err := db.Create(&user).Error; err != nil {
				t.Fatal(err)
			}
			entry := models.SelfDBAccess{UserID: user.ID, Host: stored, Port: 5432,
				Protocol: "postgres", Username: "dbuser", Database: "app"}
			if err := db.Create(&entry).Error; err != nil {
				t.Fatal(err)
			}
			alias := models.DatabaseAlias{UserID: &user.ID, ResolveFrom: "mydb", Host: stored,
				Port: 5432, Protocol: "postgres"}
			if err := db.Create(&alias).Error; err != nil {
				t.Fatal(err)
			}
			for _, target := range []string{"2001:db8::1", "[2001:db8::1]", "dbuser@[2001:db8::1]:5432:postgres", "mydb"} {
				got, err := ResolveTarget(db, user, target)
				if err != nil {
					t.Fatalf("%s: %v", target, err)
				}
				if got.ID != entry.ID || got.Host != "2001:db8::1" {
					t.Fatalf("%s: unexpected access %+v", target, got)
				}
			}
			if _, err := ResolveTarget(db, user, "[2001:db8::2]:5432:postgres"); err == nil {
				t.Fatal("access to a different IPv6 target must be denied")
			}
		})
	}
}

func TestIPv6DBClientArgs(t *testing.T) {
	for _, protocol := range []string{"mysql", "postgres", "redis"} {
		bare := models.DBAccessRight{Protocol: protocol, Host: "2001:db8::1", Port: 1234, Username: "dbuser"}
		bracketed := bare
		bracketed.Host = "[2001:db8::1]"
		if got, want := buildClientArgs(bracketed), buildClientArgs(bare); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: bracketed args %v differ from bare args %v", protocol, got, want)
		}
	}
}

func TestConnectWrapsDBClientWithTTYRec(t *testing.T) {
	tmpDir := t.TempDir()
	if err := os.Chmod(tmpDir, 0700); err != nil {
		t.Fatal(err)
	}
	binDir := filepath.Join(tmpDir, "bin")
	ttyrecDir := filepath.Join(tmpDir, "ttyrec")
	ttyrecLog := filepath.Join(tmpDir, "ttyrec.args")
	clientLog := filepath.Join(tmpDir, "client.args")

	for _, dir := range []string{binDir, ttyrecDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	ttyrecScript := "#!/bin/sh\n" +
		"printf '%s\\n' \"$@\" > \"" + ttyrecLog + "\"\n" +
		"file=''\n" +
		"if [ \"$1\" = '-f' ]; then\n" +
		"  file=\"$2\"\n" +
		"  shift 2\n" +
		"fi\n" +
		"if [ \"$1\" = '--' ]; then\n" +
		"  shift\n" +
		"fi\n" +
		"printf 'ttyrec output' > \"$file\"\n" +
		"exec \"$@\"\n"
	if err := os.WriteFile(filepath.Join(binDir, "ttyrec"), []byte(ttyrecScript), 0o755); err != nil {
		t.Fatalf("write ttyrec stub: %v", err)
	}

	clientEnvLog := filepath.Join(tmpDir, "client.env")
	clientScript := "#!/bin/sh\n" +
		"printf '%s\\n' \"$@\" > \"" + clientLog + "\"\n" +
		"printf '%s\\n' \"MYSQL_PWD=$MYSQL_PWD\" > \"" + clientEnvLog + "\"\n"
	if err := os.WriteFile(filepath.Join(binDir, "mariadb"), []byte(clientScript), 0o755); err != nil {
		t.Fatalf("write mariadb stub: %v", err)
	}

	origPath := os.Getenv("PATH")
	t.Setenv("PATH", binDir+":"+origPath)

	cfg := config.DefaultConfig()
	cfg.TTYRec.Enabled = true
	cfg.Paths.TtyrecDir = ttyrecDir
	if err := os.Chmod(ttyrecDir, 0700); err != nil {
		t.Fatal(err)
	}
	_ = config.Load()
	config.SetForTesting(cfg)
	defer config.ResetForTesting()

	access := models.DBAccessRight{
		Host:     "db.example.internal",
		Port:     3306,
		Protocol: "mysql",
		Username: "dbuser",
		Password: "secret",
		Database: "appdb",
	}
	user := models.User{Username: "alice"}

	if err := Connect(nil, user, access); err != nil {
		t.Fatalf("Connect returned error: %v", err)
	}

	ttyrecArgs, err := os.ReadFile(ttyrecLog)
	if err != nil {
		t.Fatalf("read ttyrec log: %v", err)
	}
	if !strings.Contains(string(ttyrecArgs), "mariadb") {
		t.Fatalf("ttyrec did not receive mariadb client command, args=%q", string(ttyrecArgs))
	}

	clientArgs, err := os.ReadFile(clientLog)
	if err != nil {
		t.Fatalf("read client log: %v", err)
	}
	clientArgsStr := string(clientArgs)
	for _, want := range []string{"-h", "db.example.internal", "-P", "3306", "-u", "dbuser", "--protocol=tcp", "--database=appdb"} {
		if !strings.Contains(clientArgsStr, want) {
			t.Fatalf("mariadb client args missing %q, args=%q", want, clientArgsStr)
		}
	}
	// The password must never appear in argv (world-readable via /proc/<pid>/cmdline).
	if strings.Contains(clientArgsStr, "secret") {
		t.Fatalf("mariadb password leaked into client argv, args=%q", clientArgsStr)
	}

	// This test replaces the sandbox/broker with a direct process, whose
	// environment represents broker input, not the jailed native client's env.
	// Real client credential isolation is covered by the dbsandbox integration tests.
	clientEnv, err := os.ReadFile(clientEnvLog)
	if err != nil {
		t.Fatalf("read broker input log: %v", err)
	}
	if got := strings.TrimSpace(string(clientEnv)); got != "MYSQL_PWD=secret" {
		t.Fatalf("expected MYSQL_PWD in broker input, got %q", got)
	}

	recordings, err := filepath.Glob(filepath.Join(ttyrecDir, "alice", "db.example.internal", "dbuser.db.example.internal:3306_*_mysql_appdb*.ttyrec.gz"))
	if err != nil {
		t.Fatalf("glob ttyrec recordings: %v", err)
	}
	if len(recordings) != 1 {
		t.Fatalf("expected one ttyrec gzip recording, got %d (%v)", len(recordings), recordings)
	}
}

func TestConnectPreservesPrivateTTYRecDirPermissions(t *testing.T) {
	tmpDir := t.TempDir()
	if err := os.Chmod(tmpDir, 0700); err != nil {
		t.Fatal(err)
	}
	binDir := filepath.Join(tmpDir, "bin")
	ttyrecDir := filepath.Join(tmpDir, "ttyrec")
	ttyrecLog := filepath.Join(tmpDir, "ttyrec.args")
	clientLog := filepath.Join(tmpDir, "client.args")
	targetDir := filepath.Join(ttyrecDir, "alice", "db.example.internal")

	for _, dir := range []string{binDir, ttyrecDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	if err := os.MkdirAll(targetDir, 0o750); err != nil {
		t.Fatalf("mkdir target dir: %v", err)
	}

	ttyrecScript := "#!/bin/sh\n" +
		"printf '%s\\n' \"$@\" > \"" + ttyrecLog + "\"\n" +
		"file=''\n" +
		"if [ \"$1\" = '-f' ]; then\n" +
		"  file=\"$2\"\n" +
		"  shift 2\n" +
		"fi\n" +
		"if [ \"$1\" = '--' ]; then\n" +
		"  shift\n" +
		"fi\n" +
		"printf 'ttyrec output' > \"$file\"\n" +
		"exec \"$@\"\n"
	if err := os.WriteFile(filepath.Join(binDir, "ttyrec"), []byte(ttyrecScript), 0o755); err != nil {
		t.Fatalf("write ttyrec stub: %v", err)
	}

	clientEnvLog := filepath.Join(tmpDir, "client.env")
	clientScript := "#!/bin/sh\n" +
		"printf '%s\\n' \"$@\" > \"" + clientLog + "\"\n" +
		"printf '%s\\n' \"MYSQL_PWD=$MYSQL_PWD\" > \"" + clientEnvLog + "\"\n"
	if err := os.WriteFile(filepath.Join(binDir, "mariadb"), []byte(clientScript), 0o755); err != nil {
		t.Fatalf("write mariadb stub: %v", err)
	}

	origPath := os.Getenv("PATH")
	t.Setenv("PATH", binDir+":"+origPath)

	cfg := config.DefaultConfig()
	cfg.TTYRec.Enabled = true
	cfg.Paths.TtyrecDir = ttyrecDir
	if err := os.Chmod(ttyrecDir, 0700); err != nil {
		t.Fatal(err)
	}
	_ = config.Load()
	config.SetForTesting(cfg)
	defer config.ResetForTesting()

	access := models.DBAccessRight{
		Host:     "db.example.internal",
		Port:     3306,
		Protocol: "mysql",
		Username: "dbuser",
		Password: "secret",
		Database: "appdb",
	}
	user := models.User{Username: "alice"}

	if err := Connect(nil, user, access); err != nil {
		t.Fatalf("Connect returned error: %v", err)
	}

	info, err := os.Stat(targetDir)
	if err != nil {
		t.Fatalf("stat target dir: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o750 {
		t.Fatalf("private ttyrec dir permissions were expanded: got %o want 750", got)
	}
}

func TestResolveDBAliasErrorsOnAmbiguousGroupAlias(t *testing.T) {
	db := newAliasTestDB(t)
	user := models.User{Username: "alice", Role: models.RoleUser, Enabled: true}
	if err := db.Create(&user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	groupA := models.Group{Name: "group-a"}
	groupB := models.Group{Name: "group-b"}
	if err := db.Create(&groupA).Error; err != nil {
		t.Fatalf("create groupA: %v", err)
	}
	if err := db.Create(&groupB).Error; err != nil {
		t.Fatalf("create groupB: %v", err)
	}
	for _, group := range []models.Group{groupA, groupB} {
		membership := models.UserGroup{UserID: user.ID, GroupID: group.ID, Role: models.GroupRoleMember}
		if err := db.Create(&membership).Error; err != nil {
			t.Fatalf("create membership: %v", err)
		}
	}

	for _, group := range []models.Group{groupA, groupB} {
		groupID := group.ID
		alias := models.DatabaseAlias{
			ResolveFrom: "shared-db",
			Host:        group.Name + ".db.internal",
			Port:        5432,
			Protocol:    "postgres",
			GroupID:     &groupID,
		}
		if err := db.Create(&alias).Error; err != nil {
			t.Fatalf("create db alias: %v", err)
		}
	}

	_, err := resolveDBAlias(db, user, "shared-db")
	if err == nil || !strings.Contains(err.Error(), "ambiguous across groups") {
		t.Fatalf("expected ambiguous alias error, got %v", err)
	}
}

func newAliasTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open test DB: %v", err)
	}
	if err := db.AutoMigrate(&models.User{}, &models.Group{}, &models.UserGroup{}, &models.DatabaseAlias{}, &models.GroupDBAccess{}, &models.GroupGuestDBAccess{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if err := db.AutoMigrate(&models.SelfDBAccess{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return db
}

func TestDBAccessFilterGuestRequiresExplicitGrant(t *testing.T) {
	db := newAliasTestDB(t)
	t.Setenv("SSH_CLIENT", "10.1.2.3 12345 22")
	user := models.User{Username: "guest", Role: models.RoleUser, Enabled: true}
	group := models.Group{Name: "ops"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&group).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&models.UserGroup{UserID: user.ID, GroupID: group.ID, Role: models.GroupRoleGuest}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&models.GroupDBAccess{GroupID: group.ID, Host: "db.internal", Port: 5432, Protocol: "postgres", Username: "broad"}).Error; err != nil {
		t.Fatal(err)
	}

	got, err := dbAccessFilter(db, user, "db.internal", 5432, "postgres")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("guest inherited broad group access: %+v", got)
	}

	grant := models.GroupGuestDBAccess{GroupID: group.ID, UserID: user.ID, Host: "db.internal", Port: 5432, Protocol: "postgres", Username: "limited"}
	if err := db.Create(&grant).Error; err != nil {
		t.Fatal(err)
	}
	got, err = dbAccessFilter(db, user, "db.internal", 5432, "postgres")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Username != "limited" {
		t.Fatalf("explicit guest grant not applied: %+v", got)
	}
}

func TestDBAccessFilterCIDRIsFailClosedWithoutClientIP(t *testing.T) {
	db := newAliasTestDB(t)
	t.Setenv("SSH_CLIENT", "")
	t.Setenv("SSH_CONNECTION", "")
	user := models.User{Username: "alice", Role: models.RoleUser, Enabled: true}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&models.SelfDBAccess{UserID: user.ID, Host: "db.internal", Port: 5432, Protocol: "postgres", Username: "dbuser", AllowedFrom: "10.0.0.0/8"}).Error; err != nil {
		t.Fatal(err)
	}
	got, err := dbAccessFilter(db, user, "db.internal", 5432, "postgres")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("CIDR-restricted access accepted without client IP: %+v", got)
	}
}

func TestResolveTargetFindsGroupDBAccessByHost(t *testing.T) {
	db := newAliasTestDB(t)

	user := models.User{Username: "alice", Role: models.RoleUser, Enabled: true}
	if err := db.Create(&user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}
	group := models.Group{Name: "group-main"}
	if err := db.Create(&group).Error; err != nil {
		t.Fatalf("create group: %v", err)
	}
	membership := models.UserGroup{UserID: user.ID, GroupID: group.ID, Role: models.GroupRoleOwner}
	if err := db.Create(&membership).Error; err != nil {
		t.Fatalf("create membership: %v", err)
	}
	access := models.GroupDBAccess{
		GroupID:  group.ID,
		Host:     "db-main.internal",
		Port:     3306,
		Protocol: "mysql",
		Username: "dbuser",
		Database: "appdb",
	}
	if err := db.Create(&access).Error; err != nil {
		t.Fatalf("create group db access: %v", err)
	}

	got, err := ResolveTarget(db, user, "db-main.internal")
	if err != nil {
		t.Fatalf("ResolveTarget returned error: %v", err)
	}
	if got.Host != access.Host || got.Protocol != access.Protocol || got.Username != access.Username {
		t.Fatalf("unexpected resolved access: %+v", got)
	}
}

func TestResolveTargetRejectsPlaintextStoredPassword(t *testing.T) {
	db := newAliasTestDB(t)

	user := models.User{Username: "alice", Role: models.RoleUser, Enabled: true}
	if err := db.Create(&user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}
	group := models.Group{Name: "group-main"}
	if err := db.Create(&group).Error; err != nil {
		t.Fatalf("create group: %v", err)
	}
	membership := models.UserGroup{UserID: user.ID, GroupID: group.ID, Role: models.GroupRoleOwner}
	if err := db.Create(&membership).Error; err != nil {
		t.Fatalf("create membership: %v", err)
	}
	access := models.GroupDBAccess{
		GroupID:  group.ID,
		Host:     "db-main.internal",
		Port:     3306,
		Protocol: "mysql",
		Username: "dbuser",
		Password: "123456",
		Database: "appdb",
	}
	if err := db.Create(&access).Error; err != nil {
		t.Fatalf("create group db access: %v", err)
	}

	got, err := ResolveTarget(db, user, "dbuser@db-main.internal")
	if err == nil || got.Password != "" {
		t.Fatal("plaintext persisted password must fail closed")
	}
	encrypted, err := cryptokey.Encrypt("123456")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&access).Update("password", encrypted).Error; err != nil {
		t.Fatal(err)
	}
	got, err = ResolveTarget(db, user, "dbuser@db-main.internal")
	if err != nil || got.Password != "123456" {
		t.Fatalf("encrypted stored password failed: %v", err)
	}
}

func TestResolveTargetResolvesBareDatabaseAliasBeforeHostParsing(t *testing.T) {
	db := newAliasTestDB(t)

	user := models.User{Username: "alice", Role: models.RoleUser, Enabled: true}
	if err := db.Create(&user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}
	group := models.Group{Name: "group-main"}
	if err := db.Create(&group).Error; err != nil {
		t.Fatalf("create group: %v", err)
	}
	membership := models.UserGroup{UserID: user.ID, GroupID: group.ID, Role: models.GroupRoleOwner}
	if err := db.Create(&membership).Error; err != nil {
		t.Fatalf("create membership: %v", err)
	}

	access := models.GroupDBAccess{
		GroupID:  group.ID,
		Host:     "db-main.internal",
		Port:     3306,
		Protocol: "mysql",
		Username: "dbuser",
		Database: "appdb",
	}
	if err := db.Create(&access).Error; err != nil {
		t.Fatalf("create group db access: %v", err)
	}

	alias := models.DatabaseAlias{
		ResolveFrom: "APPDB",
		Host:        access.Host,
		Port:        access.Port,
		Protocol:    access.Protocol,
		GroupID:     &group.ID,
	}
	if err := db.Create(&alias).Error; err != nil {
		t.Fatalf("create group db alias: %v", err)
	}

	got, err := ResolveTarget(db, user, "APPDB")
	if err != nil {
		t.Fatalf("ResolveTarget returned error: %v", err)
	}
	if got.Host != access.Host || got.Port != access.Port || got.Protocol != access.Protocol {
		t.Fatalf("unexpected resolved access from alias: %+v", got)
	}
}

func TestResolveTargetDetailedReportsRequestedAndEffectiveTargets(t *testing.T) {
	db := newAliasTestDB(t)

	user := models.User{Username: "alice", Role: models.RoleUser, Enabled: true}
	if err := db.Create(&user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}
	group := models.Group{Name: "group-main"}
	if err := db.Create(&group).Error; err != nil {
		t.Fatalf("create group: %v", err)
	}
	membership := models.UserGroup{UserID: user.ID, GroupID: group.ID, Role: models.GroupRoleOwner}
	if err := db.Create(&membership).Error; err != nil {
		t.Fatalf("create membership: %v", err)
	}

	access := models.GroupDBAccess{
		GroupID:  group.ID,
		Host:     "db-main.internal",
		Port:     3306,
		Protocol: "mysql",
		Username: "dbuser",
		Database: "appdb",
	}
	if err := db.Create(&access).Error; err != nil {
		t.Fatalf("create group db access: %v", err)
	}

	alias := models.DatabaseAlias{
		ResolveFrom: "APPDB",
		Host:        access.Host,
		Port:        access.Port,
		Protocol:    access.Protocol,
		GroupID:     &group.ID,
	}
	if err := db.Create(&alias).Error; err != nil {
		t.Fatalf("create group db alias: %v", err)
	}

	got, details, err := ResolveTargetDetailed(db, user, "APPDB")
	if err != nil {
		t.Fatalf("ResolveTargetDetailed returned error: %v", err)
	}
	if got.Host != access.Host || got.Username != access.Username {
		t.Fatalf("unexpected resolved access: %+v", got)
	}
	if details.RequestedTarget != "APPDB" {
		t.Fatalf("RequestedTarget = %q, want APPDB", details.RequestedTarget)
	}
	if !details.AliasResolved || details.AliasName != "APPDB" {
		t.Fatalf("expected alias resolution details, got %+v", details)
	}
	if details.EffectiveHost != access.Host || details.EffectiveUser != access.Username {
		t.Fatalf("unexpected effective details: %+v", details)
	}
	if details.AccessSource != "group-"+group.Name {
		t.Fatalf("AccessSource = %q, want group-%s", details.AccessSource, group.Name)
	}
}

func TestBuildClientArgsAndBrokerInputKeepPasswordOutOfArgv(t *testing.T) {
	tests := []struct {
		protocol string
		wantEnv  string // in-process broker input, never the native client's env
	}{
		{protocol: "mysql", wantEnv: "MYSQL_PWD=secret"},
		{protocol: "postgres", wantEnv: "PGPASSWORD=secret"},
		{protocol: "redis", wantEnv: "REDISCLI_AUTH=secret"},
	}
	for _, tt := range tests {
		t.Run(tt.protocol, func(t *testing.T) {
			access := models.DBAccessRight{
				Host: "db.internal", Port: 5432, Protocol: tt.protocol,
				Username: "dbuser", Password: "secret", Database: "appdb",
			}
			args := buildClientArgs(access)
			for _, a := range args {
				if strings.Contains(a, "secret") {
					t.Fatalf("password leaked into argv: %q", args)
				}
			}
			env := brokerEnv(access)
			found := false
			for _, e := range env {
				if e == tt.wantEnv {
					found = true
				}
			}
			if !found {
				t.Fatalf("brokerEnv missing %q, got %v", tt.wantEnv, env)
			}
		})
	}

	// No password means no credential is sent to the broker.
	if env := brokerEnv(models.DBAccessRight{Protocol: "mysql", Host: "h", Port: 3306}); len(env) != 0 {
		t.Fatalf("expected no env for empty password, got %v", env)
	}
}

func TestRedisClientArgsSelectConfiguredDatabase(t *testing.T) {
	access := models.DBAccessRight{
		Host: "db.internal", Port: 6379, Protocol: "redis",
		Username: "reader", Database: "2",
	}
	want := []string{"-h", "db.internal", "-p", "6379", "--user", "reader", "-n", "2"}
	if got := buildClientArgs(access); !reflect.DeepEqual(got, want) {
		t.Fatalf("buildClientArgs() = %q, want %q", got, want)
	}

	access.Database = ""
	for _, arg := range buildClientArgs(access) {
		if arg == "-n" {
			t.Fatal("empty Redis database must keep the server default")
		}
	}
}

func TestConnectUpdatesLastConnectionForSelfDBAccess(t *testing.T) {
	db := newAliasTestDB(t)

	user := models.User{Username: "alice", Role: models.RoleUser, Enabled: true}
	if err := db.Create(&user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}
	access := models.SelfDBAccess{
		UserID:   user.ID,
		Host:     "db-main.internal",
		Port:     3306,
		Protocol: "mysql",
		Username: "dbuser",
		Database: "appdb",
	}
	if err := db.Create(&access).Error; err != nil {
		t.Fatalf("create self db access: %v", err)
	}

	stubClientBinary(t, "mariadb")

	cfg := config.DefaultConfig()
	cfg.TTYRec.Enabled = false
	_ = config.Load()
	config.SetForTesting(cfg)
	defer config.ResetForTesting()

	err := Connect(db, user, models.DBAccessRight{
		ID:       access.ID,
		Source:   "account-" + user.Username,
		Host:     access.Host,
		Port:     access.Port,
		Protocol: access.Protocol,
		Username: access.Username,
		Database: access.Database,
	})
	if err != nil {
		t.Fatalf("Connect returned error: %v", err)
	}

	var got models.SelfDBAccess
	if err := db.First(&got, "id = ?", access.ID).Error; err != nil {
		t.Fatalf("reload self db access: %v", err)
	}
	if got.LastConnection.IsZero() {
		t.Fatal("expected last_connection to be updated for self db access")
	}
}

func TestConnectUpdatesLastConnectionForGroupDBAccess(t *testing.T) {
	db := newAliasTestDB(t)

	user := models.User{Username: "alice", Role: models.RoleUser, Enabled: true}
	if err := db.Create(&user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}
	group := models.Group{Name: "group-main"}
	if err := db.Create(&group).Error; err != nil {
		t.Fatalf("create group: %v", err)
	}
	access := models.GroupDBAccess{
		GroupID:  group.ID,
		Host:     "db-main.internal",
		Port:     3306,
		Protocol: "mysql",
		Username: "dbuser",
		Database: "appdb",
	}
	if err := db.Create(&access).Error; err != nil {
		t.Fatalf("create group db access: %v", err)
	}

	stubClientBinary(t, "mariadb")

	cfg := config.DefaultConfig()
	cfg.TTYRec.Enabled = false
	_ = config.Load()
	config.SetForTesting(cfg)
	defer config.ResetForTesting()

	err := Connect(db, user, models.DBAccessRight{
		ID:       access.ID,
		Source:   "group-" + group.Name,
		Host:     access.Host,
		Port:     access.Port,
		Protocol: access.Protocol,
		Username: access.Username,
		Database: access.Database,
	})
	if err != nil {
		t.Fatalf("Connect returned error: %v", err)
	}

	var got models.GroupDBAccess
	if err := db.First(&got, "id = ?", access.ID).Error; err != nil {
		t.Fatalf("reload group db access: %v", err)
	}
	if got.LastConnection.IsZero() {
		t.Fatal("expected last_connection to be updated for group db access")
	}
}

func stubClientBinary(t *testing.T, name string) {
	t.Helper()

	tmpDir := t.TempDir()
	if err := os.Chmod(tmpDir, 0700); err != nil {
		t.Fatal(err)
	}
	binDir := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", binDir, err)
	}

	clientScript := "#!/bin/sh\n" +
		"sleep 0.01\n"
	if err := os.WriteFile(filepath.Join(binDir, name), []byte(clientScript), 0o755); err != nil {
		t.Fatalf("write %s stub: %v", name, err)
	}

	origPath := os.Getenv("PATH")
	t.Setenv("PATH", binDir+":"+origPath)
}

func init() {
	// Only recording and access metadata are exercised here. This direct
	// process stands in for the privileged broker, including its credential input.
	// dbsandbox integration tests exercise the actual isolated native clients.
	sandboxCommand = func(ctx context.Context, host string, port int64, bin string, args, env []string) (*exec.Cmd, func(), error) {
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Env = append(os.Environ(), env...)
		return cmd, func() {}, nil
	}
}

func TestPublishRecordingRejectsEscapingSymlinkAndOverwrite(t *testing.T) {
	base, outside := t.TempDir(), t.TempDir()
	if err := os.Chmod(base, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Paths.TtyrecDir = base
	_ = config.Load()
	config.SetForTesting(cfg)
	defer config.ResetForTesting()
	source := filepath.Join(t.TempDir(), "recording.gz")
	if err := os.WriteFile(source, []byte("recording"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(base, "alice")); err != nil {
		t.Fatal(err)
	}
	if err := publishRecording(source, "alice/db/session.gz"); err == nil {
		t.Fatal("escaped recording tree")
	}
	if err := os.Remove(filepath.Join(base, "alice")); err != nil {
		t.Fatal(err)
	}
	if err := publishRecording(source, "alice/db/session.gz"); err != nil {
		t.Fatal(err)
	}
	if err := publishRecording(source, "alice/db/session.gz"); err == nil {
		t.Fatal("overwrote existing recording")
	}
}
