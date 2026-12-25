//go:build windows

package main

import (
	"fmt"
	"os"
	"testing"
)

// The exit-code reading taskExists relies on, against the real schtasks.exe (a read-only query of
// a name no one registers): "not registered" must come back as false with no error.
func TestTaskExistsAnswersNoForAMissingTask(t *testing.T) {
	got, err := taskExists(fmt.Sprintf("PatchSeerTestNoSuchTask%d", os.Getpid()))
	if got || err != nil {
		t.Fatalf("taskExists = %v, %v; want false, nil", got, err)
	}
}

// A SystemRoot that is not a path is an error, never "not registered".
func TestTaskExistsFailsClosed(t *testing.T) {
	t.Setenv("SystemRoot", "")
	if got, err := taskExists("X"); got || err == nil {
		t.Fatalf("taskExists = %v, %v; want an error", got, err)
	}
}
