package runner

import (
	"testing"

	"github.com/patchseer/patchseer/internal/inventory"
)

// Self-check plan (to-do 2026-12-11): every run asks about the scanner's own build and the installed Go.
func TestDefaultReadersIncludeSelfBuild(t *testing.T) {
	names := map[string]bool{}
	for _, r := range DefaultReaders(setup(t), nil) {
		names[r.Name()] = true
	}
	for _, want := range []string{"self_build", "go_install"} {
		if !names[want] {
			t.Errorf("DefaultReaders lacks %s: %v", want, names)
		}
	}
}

// Final review, Important 1: the scanner's own modules get the same GOPRIVATE the lockfiles reader gets.
func TestSelfBuildGetsGoPrivate(t *testing.T) {
	t.Setenv("GOPRIVATE", "corp.example.com")
	var self, lock string
	found := 0
	for _, r := range DefaultReaders(setup(t), nil) {
		switch r := r.(type) {
		case inventory.SelfBuild:
			self, found = r.GoPrivate, found+1
		case inventory.Lockfiles:
			lock, found = r.GoPrivate, found+1
		}
	}
	if found != 2 || self == "" || self != lock {
		t.Fatalf("found %d readers; SelfBuild.GoPrivate %q, Lockfiles.GoPrivate %q: want the same, set", found, self, lock)
	}
}
