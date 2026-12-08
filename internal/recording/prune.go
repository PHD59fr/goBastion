package recording

import (
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Prune deletes published recordings older than maxAge, with their integrity
// sidecar. It only visits <archive>/<account>/<server>/<file>: spools, staging
// directories and anything else are left alone. Account directories are
// writable by their owner, so every step is relative to a held descriptor and
// never follows a symbolic link. Age comes from the file modification time.
func Prune(archive string, maxAge time.Duration, now time.Time, log *slog.Logger) (removed int, err error) {
	if maxAge <= 0 {
		return 0, nil
	}
	base, err := openArchiveDirectory(archive, ".", os.Geteuid())
	if err != nil {
		return 0, err
	}
	defer func() { _ = base.Close() }()
	cutoff := now.Add(-maxAge)

	var failures []error
	visit := func(parent *os.File, fn func(name string, child *os.File)) {
		entries, err := parent.ReadDir(-1)
		if err != nil {
			failures = append(failures, err)
			return
		}
		for _, entry := range entries {
			if !entry.IsDir() || !validRecordingComponent(entry.Name()) {
				continue
			}
			fd, err := unix.Openat(int(parent.Fd()), entry.Name(), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if err != nil {
				if !errors.Is(err, fs.ErrNotExist) {
					failures = append(failures, err)
				}
				continue
			}
			child := os.NewFile(uintptr(fd), entry.Name())
			fn(entry.Name(), child)
			_ = child.Close()
		}
	}

	visit(base, func(account string, accountDir *os.File) {
		visit(accountDir, func(server string, serverDir *os.File) {
			files, err := serverDir.ReadDir(-1)
			if err != nil {
				failures = append(failures, err)
				return
			}
			fd := int(serverDir.Fd())
			for _, file := range files {
				name := file.Name()
				if !publishedRecordingName(name) {
					continue
				}
				var st unix.Stat_t
				if err := unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
					continue
				}
				if st.Mode&unix.S_IFMT != unix.S_IFREG || !time.Unix(st.Mtim.Unix()).Before(cutoff) {
					continue
				}
				path := filepath.Join(account, server, name)
				if err := unix.Unlinkat(fd, name, 0); err != nil {
					if !errors.Is(err, fs.ErrNotExist) {
						failures = append(failures, err)
					}
					continue
				}
				removed++
				log.Info("recording_pruned", slog.String("path", path))
				if err := unix.Unlinkat(fd, publishIntegrityName(name), 0); err != nil && !errors.Is(err, fs.ErrNotExist) {
					failures = append(failures, err)
				}
			}
		})
	})
	return removed, errors.Join(failures...)
}

func publishedRecordingName(name string) bool {
	if strings.HasPrefix(name, ".") {
		return false
	}
	return strings.HasSuffix(name, ".ttyrec.gz") || strings.HasSuffix(name, ".ttyrec") || strings.HasSuffix(name, ".gobrec")
}
