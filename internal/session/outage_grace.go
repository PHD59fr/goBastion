package session

import (
	"errors"
	"time"

	"gorm.io/gorm"
)

// databaseOutageGrace bounds how long a running session survives while the
// bastion database cannot answer its authorization checks. A decision read from
// the database is never delayed.
var databaseOutageGrace = 5 * time.Second

// outageGrace tracks the time since the last successful authorization check.
type outageGrace struct {
	limit       time.Duration
	lastSuccess time.Time
}

func newOutageGrace() outageGrace {
	return outageGrace{limit: databaseOutageGrace, lastSuccess: time.Now()}
}

func (g *outageGrace) succeeded() { g.lastSuccess = time.Now() }

// tolerates reports whether a failed check may be retried at the next poll.
func (g *outageGrace) tolerates(err error) bool {
	for _, verdict := range []error{errSessionKillRequested, errDBActorRevoked, errDBTargetChanged, gorm.ErrRecordNotFound} {
		if errors.Is(err, verdict) {
			return false
		}
	}
	return time.Since(g.lastSuccess) < g.limit
}
