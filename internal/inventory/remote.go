package inventory

import (
	"errors"
	"strings"
)

// driveRemote is GetDriveTypeW's DRIVE_REMOTE (windows.DRIVE_REMOTE): a drive letter mapped to a
// network share.
const driveRemote = 4

// remotePath reports whether p is on a network share: a \\host or //host path, or a drive letter
// mapped to a share (milestone 3e, Question 57). Opening one sends the user's credentials to the
// host and a dead one stalls the run, so a reader never opens such a path that it found in the
// registry, an environment variable or a configuration file: it counts it unread. GetDriveTypeW
// reads the local drive mapping, so a disconnected mapped drive still reports remote.
func remotePath(p string) bool { return remotePathWith(p, driveTypeOf) }

// driveTypeOf is the drive-type lookup remotePath uses; a test swaps it to make a drive letter read
// as mapped without touching any share.
var driveTypeOf = systemDriveType

// errRemote is what a path on a network share reads as through readLocal: a configuration reader
// already treats a file that exists but cannot be read as private (final review I3).
var errRemote = errors.New("on a network share: not read")

// readLocal is read, except that a path on a network share is never opened: it reads as errRemote.
// For paths found in an environment variable or a configuration file (Question 57).
func readLocal(read func(string) ([]byte, error)) func(string) ([]byte, error) {
	return func(p string) ([]byte, error) {
		if remotePath(p) {
			return nil, errRemote
		}
		return read(p)
	}
}

// remotePathWith is remotePath with the drive-type lookup as a parameter (tests use a fake).
func remotePathWith(p string, driveType func(root string) uint32) bool {
	if strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, "//") {
		return true
	}
	if len(p) >= 2 && p[1] == ':' && ('A' <= p[0] && p[0] <= 'Z' || 'a' <= p[0] && p[0] <= 'z') {
		return driveType(strings.ToUpper(p[:1])+`:\`) == driveRemote
	}
	return false
}
