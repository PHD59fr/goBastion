package session

import (
	"context"
	"database/sql/driver"
	"errors"
	"fmt"
	"net"
	"testing"

	"github.com/go-sql-driver/mysql"
	"gorm.io/gorm"
)

func TestSessionRevocationReason(t *testing.T) {
	secret := errors.New("dial user:password@db")
	for _, tc := range []struct {
		err, queryErr error
		want          string
	}{
		{nil, nil, "account authorization changed"},
		{errSessionKillRequested, nil, errSessionKillRequested.Error()},
		{secret, context.DeadlineExceeded, "authorization check timed out"},
		{gorm.ErrRecordNotFound, nil, "account no longer exists"},
		{fmt.Errorf("query: %w", driver.ErrBadConn), nil, "bastion database connection lost"},
		{mysql.ErrInvalidConn, nil, "bastion database connection lost"},
		{&net.OpError{Op: "read", Err: secret}, nil, "bastion database connection lost"},
		{secret, nil, "authorization check failed"},
	} {
		if got := sessionRevocationReason(tc.err, tc.queryErr); got != tc.want {
			t.Errorf("sessionRevocationReason(%v, %v) = %q, want %q", tc.err, tc.queryErr, got, tc.want)
		}
	}
}
