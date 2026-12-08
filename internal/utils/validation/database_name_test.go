package validation

import "testing"

func TestIsValidDatabaseName(t *testing.T) {
	for _, name := range []string{"", "app", "app_prod-2", "My Base"} {
		if !IsValidDatabaseName(name) {
			t.Errorf("rejected %q", name)
		}
	}
	for _, name := range []string{"--init-command=x", "-e", "dbname=x host=other", "postgresql://other/x", "a\nb"} {
		if IsValidDatabaseName(name) {
			t.Errorf("accepted %q", name)
		}
	}
}
