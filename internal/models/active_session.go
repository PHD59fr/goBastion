package models

import (
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// ActiveSession tracks authenticated sessions currently running on one bastion instance.
// It is used for instance-wide session concurrency limits.
type ActiveSession struct {
	SessionID  string `gorm:"primaryKey;column:session_id"`
	InstanceID string `gorm:"index;not null"`
	Username   string `gorm:"index;not null"`
	PID        int    `gorm:"not null"`
	// ProcessIdentity binds PID to its kernel start time and PID namespace.
	// Empty identities are retained for live legacy sessions until they drain.
	ProcessIdentity string `gorm:"size:80;not null;default:''"`
	Kind            string `gorm:"not null"`
	// KillRequestedBy names the administrator who asked this session to stop.
	KillRequestedBy string `gorm:"size:64;not null;default:''"`
	// Target is a display-only destination (host:port) validated before storage.
	Target string `gorm:"size:255;not null;default:''"`
	// SourceIP is the SSH client address of the session.
	SourceIP string `gorm:"size:64;not null;default:''"`
	// LastActivityAt is the last terminal input seen by the owning process;
	// nil when the session has no terminal or the process never observed one.
	LastActivityAt *time.Time
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

func (s *ActiveSession) BeforeCreate(*gorm.DB) error {
	if s.SessionID == "" {
		s.SessionID = uuid.NewString()
	}
	return nil
}
