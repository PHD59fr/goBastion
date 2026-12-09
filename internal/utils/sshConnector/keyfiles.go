package sshConnector

import (
	"os"
	"regexp"
	"time"

	"golang.org/x/sys/unix"
)

// staleKeyFileAge is how old a temporary egress key file must be before a
// later session removes it. SSH reads the key only while it authenticates
// (including ProxyJump hops), so a concurrent session's file is never this old
// while still needed.
const staleKeyFileAge = 10 * time.Minute

var keyFileName = regexp.MustCompile(`^sshkey-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.pem$`)

// sweepStaleKeyFiles removes temporary egress key files left in dir by a
// session that ended without its cleanup (for example a forced termination).
// The directory is opened without following symlinks and must be a directory
// owned by the current user; only regular files owned by the current user,
// with the exact generated name and older than cutoff, are unlinked relative
// to the directory descriptor. Errors leave files in place.
func sweepStaleKeyFiles(dir string, cutoff time.Time) int {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0
	}
	f := os.NewFile(uintptr(fd), dir)
	defer func() { _ = f.Close() }()
	uid := os.Geteuid()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || int(st.Uid) != uid {
		return 0
	}
	names, err := f.Readdirnames(-1)
	if err != nil {
		return 0
	}
	removed := 0
	for _, name := range names {
		if !keyFileName.MatchString(name) {
			continue
		}
		var fst unix.Stat_t
		if err := unix.Fstatat(fd, name, &fst, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			continue
		}
		if fst.Mode&unix.S_IFMT != unix.S_IFREG || int(fst.Uid) != uid {
			continue
		}
		if !time.Unix(int64(fst.Mtim.Sec), int64(fst.Mtim.Nsec)).Before(cutoff) {
			continue
		}
		if unix.Unlinkat(fd, name, 0) == nil {
			removed++
		}
	}
	return removed
}
