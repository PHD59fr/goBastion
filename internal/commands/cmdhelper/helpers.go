package cmdhelper

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"

	"goBastion/internal/models"
	"goBastion/internal/utils"
	"goBastion/internal/utils/console"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

func RequirePermission(db *gorm.DB, user *models.User, permission, resource, title string) error {
	if !user.CanDo(db, permission, resource) {
		console.ErrorBlock(title, "Access Denied", fmt.Sprintf("You do not have permission to perform this action on '%s'.", resource))
		return fmt.Errorf("access denied for %s", user.Username)
	}
	return nil
}

func FindGroup(db *gorm.DB, name, title string) (*models.Group, error) {
	var g models.Group
	if err := db.Where("name = ?", name).First(&g).Error; err != nil {
		console.ErrorBlock(title, "Not Found", fmt.Sprintf("Group '%s' not found.", name))
		return nil, err
	}
	return &g, nil
}

func FindUser(db *gorm.DB, username, title string) (*models.User, error) {
	var u models.User
	if err := db.Where("username = ?", username).First(&u).Error; err != nil {
		console.ErrorBlock(title, "Not Found", fmt.Sprintf("User '%s' not found.", username))
		return nil, err
	}
	return &u, nil
}

func FindRealm(db *gorm.DB, name, title string) (*models.Realm, error) {
	var r models.Realm
	if err := db.Where("name = ?", name).First(&r).Error; err != nil {
		console.ErrorBlock(title, "Not Found", fmt.Sprintf("Realm '%s' not found.", name))
		return nil, err
	}
	return &r, nil
}

func EnsureNotLastAdmin(db *gorm.DB, title string) error {
	var count int64
	if err := db.Model(&models.User{}).Where("role = ? AND deleted_at IS NULL", models.RoleAdmin).Count(&count).Error; err != nil {
		return fmt.Errorf("error counting admins: %w", err)
	}
	if count <= 1 {
		console.ErrorBlock(title, "Operation Denied", "Cannot demote or remove the last remaining admin.")
		return fmt.Errorf("cannot demote the last remaining admin")
	}
	return nil
}

func ReadInput(prompt string) (string, error) {
	fmt.Print(prompt)
	reader := bufio.NewReader(os.Stdin)
	input, err := reader.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(input), nil
}

func ParseUUID(id, title string) (uuid.UUID, error) {
	parsed, err := uuid.Parse(id)
	if err != nil {
		console.ErrorBlock(title, "Invalid UUID", fmt.Sprintf("'%s' is not a valid UUID.", id))
		return uuid.Nil, err
	}
	return parsed, nil
}

// ShortIDLen is the number of characters shown for identifiers in listings.
const ShortIDLen = utils.ShortIDLen

// Errors returned by ResolveID. Use IDMessage to present them.
var (
	ErrIDFormat    = errors.New("invalid ID format")
	ErrIDNotFound  = errors.New("no entry matches this ID")
	ErrIDAmbiguous = errors.New("ID is ambiguous; give more characters")
	ErrIDLookup    = errors.New("ID lookup failed")
)

// IDMessage returns the user-facing text for a ResolveID error. Database
// errors are not shown: the caller logs or returns the wrapped error.
func IDMessage(err error) string {
	switch {
	case errors.Is(err, ErrIDFormat):
		return "Invalid ID: give the full ID or at least its first 8 characters."
	case errors.Is(err, ErrIDNotFound):
		return "No entry matches this ID."
	case errors.Is(err, ErrIDAmbiguous):
		return "Several entries start with this ID; give more characters."
	default:
		return "The ID could not be looked up. Try again later."
	}
}

// ResolveID accepts a full UUID or a prefix of at least ShortIDLen hex
// characters. scope selects the candidate rows (model and ownership filters)
// and is only queried for a prefix. Matching happens in Go so it behaves the
// same on SQLite, MySQL and PostgreSQL.
func ResolveID(scope *gorm.DB, input string) (uuid.UUID, error) {
	input = strings.ToLower(strings.TrimSpace(input))
	if parsed, err := uuid.Parse(input); err == nil {
		return parsed, nil
	}
	if len(input) < ShortIDLen || len(input) >= 36 || strings.Trim(input, "0123456789abcdef-") != "" {
		return uuid.Nil, ErrIDFormat
	}
	var ids []uuid.UUID
	if err := scope.Pluck("id", &ids).Error; err != nil {
		return uuid.Nil, fmt.Errorf("%w: %w", ErrIDLookup, err)
	}
	var match uuid.UUID
	found := 0
	for _, id := range ids {
		if strings.HasPrefix(id.String(), input) {
			match = id
			found++
		}
	}
	switch found {
	case 0:
		return uuid.Nil, ErrIDNotFound
	case 1:
		return match, nil
	}
	return uuid.Nil, ErrIDAmbiguous
}
