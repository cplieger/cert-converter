package outputpolicy

import (
	"os"
	"slices"
)

// FileMode is the mode every file cert-converter writes in /output takes, as
// OUTPUT_FILE_MODE spells it.
type FileMode string

// The two file modes.
const (
	// FileModeOwner lets only the owner, the container's user, read the files.
	FileModeOwner FileMode = "0600"
	// FileModeGroup lets the file's group read them too.
	FileModeGroup FileMode = "0640"
)

// fileModes is the accepted value domain, stated ONCE, as lifecycleModes is.
var fileModes = [...]FileMode{FileModeOwner, FileModeGroup}

// DefaultFileMode is the mode an unset or empty OUTPUT_FILE_MODE means.
func DefaultFileMode() FileMode { return FileModeOwner }

// ParseFileMode reads a raw OUTPUT_FILE_MODE value. Empty means the default.
// Any other value outside the domain, a different spelling of the same number
// included, returns the default with known false: the value widens who can read
// private keys, so a value that is not exactly one of the two keeps them
// owner-only.
func ParseFileMode(raw string) (mode FileMode, known bool) {
	if raw == "" {
		return DefaultFileMode(), true
	}
	if m := FileMode(raw); slices.Contains(fileModes[:], m) {
		return m, true
	}
	return DefaultFileMode(), false
}

// FileModes returns the accepted OUTPUT_FILE_MODE values, for the caller's
// warning.
func FileModes() []FileMode {
	return slices.Clone(fileModes[:])
}

// Perm is the permission bits m names. Every value but FileModeGroup, the empty
// zero value included, is owner-only.
func (m FileMode) Perm() os.FileMode {
	if m == FileModeGroup {
		return 0o640
	}
	return 0o600
}
