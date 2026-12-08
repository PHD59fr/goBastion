package cmdhelper

import (
	"errors"
	"flag"
	"fmt"
)

var errUnexpectedArgument = errors.New("unexpected argument")

// Parse parses the options and refuses leftover words. The flag package stops
// at the first one and would silently drop every option after it, such as an
// expiry or a source restriction. The word is not echoed: it can be the rest of
// an unquoted password.
func Parse(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		fmt.Printf("⛔ Unexpected argument after %d accepted one(s). Quote values containing spaces.\n", len(args)-fs.NArg())
		return errUnexpectedArgument
	}
	return nil
}
