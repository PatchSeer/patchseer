//go:build windows

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// registerTask registers (or replaces) the PatchSeer task from its definition, for this account,
// with schtasks.exe from the system folder (never one found on the PATH). The definition goes
// through a new temp file this function creates and removes; nothing else is written.
func registerTask(def []byte) error {
	root := os.Getenv("SystemRoot")
	if root == "" || !filepath.IsAbs(root) {
		return errors.New("SystemRoot is not an absolute path")
	}
	f, err := os.CreateTemp("", "patchseer-task-*.xml")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if _, err := f.Write(def); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, filepath.Join(root, "System32", "schtasks.exe"), "/create", "/tn", taskName, "/xml", name, "/f").CombinedOutput()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return schtasksError(exit.ExitCode(), out)
	}
	return err
}

// deleteTask removes the PatchSeer task, with schtasks.exe from the system folder.
func deleteTask() error {
	root := os.Getenv("SystemRoot")
	if root == "" || !filepath.IsAbs(root) {
		return errors.New("SystemRoot is not an absolute path")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, filepath.Join(root, "System32", "schtasks.exe"), "/delete", "/tn", taskName, "/f").CombinedOutput()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return schtasksError(exit.ExitCode(), out)
	}
	return err
}
