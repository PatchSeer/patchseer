package report

import "testing"

// A friend has no list of their own: the shared one names the winget package that updates a program.
func TestUpdateCommandFromSharedList(t *testing.T) {
	var in Input
	in.LoadConfig(t.TempDir())
	if got := in.WingetIDs["program:7-zip|igor pavlov"]; got != "7zip.7zip" {
		t.Errorf("winget ID = %q", got)
	}
}
