package cmdhelper

import (
	"errors"
	"strings"
	"testing"

	"goBastion/internal/models"

	"github.com/glebarez/sqlite"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

func TestResolveID(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:resolveid?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("CREATE TABLE piv_trust_anchors (id text primary key, name text, cert_pem text, added_by_id text, created_at datetime, updated_at datetime, deleted_at datetime)").Error; err != nil {
		t.Fatal(err)
	}
	a := models.PIVTrustAnchor{ID: uuid.New(), Name: "a", CertPEM: "x", AddedByID: uuid.New()}
	if err := db.Create(&a).Error; err != nil {
		t.Fatal(err)
	}
	scope := func() *gorm.DB { return db.Model(&models.PIVTrustAnchor{}) }
	short := a.ID.String()[:8]
	for _, in := range []string{short, a.ID.String(), " " + short + " "} {
		if got, err := ResolveID(scope(), in); err != nil || got != a.ID {
			t.Fatalf("%q: %v %v", in, got, err)
		}
	}
	if _, err := ResolveID(scope(), "ABCDEF12"); !errors.Is(err, ErrIDNotFound) && a.ID.String()[:8] != "abcdef12" {
		t.Fatalf("unknown prefix: %v", err)
	}
	for _, in := range []string{"abc", "zzzzzzzz", "1234567'; --"} {
		if _, err := ResolveID(scope(), in); !errors.Is(err, ErrIDFormat) {
			t.Fatalf("%q: %v", in, err)
		}
	}
}

func TestResolveIDAmbiguityScopeAndMessages(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:resolveid_scope?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("CREATE TABLE piv_trust_anchors (id text primary key, name text, cert_pem text, added_by_id text, created_at datetime, updated_at datetime, deleted_at datetime)").Error; err != nil {
		t.Fatal(err)
	}
	alice, bob := uuid.New(), uuid.New()
	insert := func(id string, owner uuid.UUID, deleted bool) {
		var deletedAt any
		if deleted {
			deletedAt = "2026-01-01 00:00:00"
		}
		if err := db.Exec("INSERT INTO piv_trust_anchors (id, name, cert_pem, added_by_id, deleted_at) VALUES (?, ?, 'x', ?, ?)", id, id, owner.String(), deletedAt).Error; err != nil {
			t.Fatal(err)
		}
	}
	insert("abcdef12-0000-4000-8000-000000000001", alice, false)
	insert("abcdef12-0000-4000-8000-000000000002", alice, false)
	insert("12345678-0000-4000-8000-000000000003", bob, false)
	insert("fedcba98-0000-4000-8000-000000000004", alice, true)
	of := func(owner uuid.UUID) *gorm.DB {
		return db.Model(&models.PIVTrustAnchor{}).Where("added_by_id = ?", owner.String())
	}

	if _, err := ResolveID(of(alice), "abcdef12"); !errors.Is(err, ErrIDAmbiguous) {
		t.Fatalf("shared prefix: %v", err)
	}
	if _, err := ResolveID(of(alice), "abcdef12-0000-4000-8000-00000000000"); !errors.Is(err, ErrIDAmbiguous) {
		t.Fatalf("35-character shared prefix: %v", err)
	}
	// Another account's entry is invisible, and so is a soft-deleted one.
	if _, err := ResolveID(of(alice), "12345678"); !errors.Is(err, ErrIDNotFound) {
		t.Fatalf("other owner: %v", err)
	}
	if got, err := ResolveID(of(bob), "12345678"); err != nil || got.String() != "12345678-0000-4000-8000-000000000003" {
		t.Fatalf("owner: %v %v", got, err)
	}
	if _, err := ResolveID(of(alice), "fedcba98"); !errors.Is(err, ErrIDNotFound) {
		t.Fatalf("soft-deleted: %v", err)
	}

	broken := db.Table("missing_table")
	_, err = ResolveID(broken, "abcdef12")
	if !errors.Is(err, ErrIDLookup) {
		t.Fatalf("lookup failure: %v", err)
	}
	if msg := IDMessage(err); strings.Contains(msg, "missing_table") || strings.Contains(strings.ToLower(msg), "sql") {
		t.Fatalf("database error shown to the user: %q", msg)
	}
	for _, e := range []error{ErrIDFormat, ErrIDNotFound, ErrIDAmbiguous} {
		if IDMessage(e) == IDMessage(ErrIDLookup) {
			t.Fatalf("%v has no specific message", e)
		}
	}
}
