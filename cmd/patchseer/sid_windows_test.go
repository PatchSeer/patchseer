//go:build windows

package main

import (
	"regexp"
	"testing"
)

// The task's principal is this account's security ID (the form that registers on Windows 11 with
// an interactive token).
func TestCurrentUserSID(t *testing.T) {
	sid, err := currentUserSID()
	if err != nil || !regexp.MustCompile(`^S-1-\d+(-\d+)+$`).MatchString(sid) {
		t.Fatalf("sid %q, err %v", sid, err)
	}
}
