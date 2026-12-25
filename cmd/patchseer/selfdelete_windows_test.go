//go:build windows

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The real deferred delete, on a throwaway file in a folder whose name has a space and "&" (both
// special to cmd.exe outside quotes): the file goes, then the emptied folders, and a file beside
// them that is not named stays.
func TestSelfDeleteRemovesExactlyItsFile(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	outer := filepath.Join(base, "Zo & co")
	bin := filepath.Join(outer, "bin")
	os.MkdirAll(bin, 0o700)
	file := filepath.Join(bin, "patchseer.exe")
	os.WriteFile(file, []byte("x"), 0o600)
	other := filepath.Join(base, "keep.txt")
	os.WriteFile(other, []byte("x"), 0o600)
	if err := selfDelete(file, []string{bin, outer}); err != nil {
		t.Fatal(err)
	}
	waitGone(t, outer)
	if _, err := os.Stat(other); err != nil {
		t.Fatal("a file that was not named was removed")
	}
}

// waitGone waits for the deferred delete to have removed dir.
func waitGone(t *testing.T, dir string) {
	t.Helper()
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if _, err := os.Lstat(dir); os.IsNotExist(err) {
			return
		}
	}
	t.Fatalf("%s is still there after 15 s", filepath.Base(dir))
}

func TestSelfDeleteRefusesAPercentSign(t *testing.T) {
	if err := selfDelete(`C:\Users\a%b\patchseer.exe`, nil); err == nil {
		t.Fatal("a path with % was given to cmd.exe")
	}
}
