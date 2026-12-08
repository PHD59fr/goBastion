package session

import (
	"context"
	"errors"
	"testing"
)

func TestDBRevocationReason(t *testing.T) {
	for _, tc := range []struct {
		err, queryErr error
		want          string
	}{
		{context.DeadlineExceeded, context.DeadlineExceeded, "authorization check timed out"},
		{errDBActorRevoked, context.DeadlineExceeded, "account or access revoked"},
		{errSessionKillRequested, nil, errSessionKillRequested.Error()},
		{errDBTargetChanged, nil, "target access changed"},
		{errDBActorRevoked, nil, "account or access revoked"},
		{errors.New("dsn=secret"), nil, "authorization check failed"},
		{nil, nil, "account disabled"},
	} {
		if got := revocationReason(tc.err, tc.queryErr); got != tc.want {
			t.Errorf("revocationReason(%v, %v) = %q, want %q", tc.err, tc.queryErr, got, tc.want)
		}
	}
}
