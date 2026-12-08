package session

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestRetryAdmissionOnlyRepeatsConflicts(t *testing.T) {
	deadlock := fmt.Errorf("session registry unavailable: %w", &mysql.MySQLError{Number: 1213})
	for _, tc := range []struct {
		name     string
		failures []error
		attempts int
		ok       bool
	}{
		{"mysql deadlock", []error{deadlock}, 2, true},
		{"postgres serialization", []error{&pgconn.PgError{Code: "40001"}}, 2, true},
		{"refusal", []error{errSessionLimitReached}, 1, false},
		{"other mysql error", []error{&mysql.MySQLError{Number: 1062}}, 1, false},
		{"persistent conflict", []error{deadlock, deadlock, deadlock, deadlock, deadlock, deadlock, deadlock}, activeSessionAdmissionAttempts, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attempts := 0
			err := retryAdmission(context.Background(), func() error {
				attempts++
				if attempts <= len(tc.failures) {
					return tc.failures[attempts-1]
				}
				return nil
			})
			if attempts != tc.attempts || (err == nil) != tc.ok {
				t.Fatalf("attempts = %d, err = %v", attempts, err)
			}
			if !tc.ok && !errors.Is(err, tc.failures[0]) {
				t.Fatalf("cause was lost: %v", err)
			}
		})
	}
}
