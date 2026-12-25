package inventory

import (
	"strings"
	"testing"
)

// Milestone 3e, Task 13 (Question 57, Review Focus 5): a \\host path or a drive letter mapped to a
// share is remote. No test opens a real UNC path (it would stall for the SMB timeout and send the
// user's credentials).
func TestRemotePath(t *testing.T) {
	const driveFixed = 3
	fixed := func(string) uint32 { return driveFixed }
	mappedZ := func(root string) uint32 {
		if strings.EqualFold(root, `Z:\`) {
			return driveRemote
		}
		return driveFixed
	}
	for _, c := range []struct {
		p         string
		driveType func(string) uint32
		want      bool
	}{
		{`\\host\share\x`, fixed, true},
		{"//host/x", fixed, true},
		{`Z:\proj`, mappedZ, true},
		{"z:/proj", mappedZ, true},
		{`Z:\proj`, fixed, false},
		{`C:\Users\x`, mappedZ, false},
		{"", mappedZ, false},
		{"relative\\path", mappedZ, false},
	} {
		if got := remotePathWith(c.p, c.driveType); got != c.want {
			t.Errorf("%q: %v, want %v", c.p, got, c.want)
		}
	}
	if remotePath(t.TempDir()) { // the real drive-type call, on a local folder
		t.Fatal("a local temp folder reads as remote")
	}
}
