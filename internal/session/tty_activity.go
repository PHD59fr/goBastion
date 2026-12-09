package session

import (
	"os"
	"syscall"
	"time"

	"golang.org/x/term"
)

// terminalInputTime returns when the session terminal was last read, which
// is how w(1) computes idle time. The kernel updates the terminal access time
// only when input is read, in steps of a few seconds. Sessions without a
// terminal on stdin (-W, SFTP, SCP, commands without -t) report false.
var terminalInputTime = stdinInputTime

func stdinInputTime() (time.Time, bool) {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return time.Time{}, false
	}
	info, err := os.Stdin.Stat()
	if err != nil {
		return time.Time{}, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return time.Time{}, false
	}
	return time.Unix(int64(st.Atim.Sec), int64(st.Atim.Nsec)), true
}
