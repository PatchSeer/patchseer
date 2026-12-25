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

// taskExists asks Windows whether the scheduled task name is registered, with schtasks.exe from
// the system folder (never one found on the PATH). Exit 0 is yes; exit 1 is no; anything else,
// including a schtasks.exe that could not start, is an error, never read as "not registered". It
// changes nothing.
func taskExists(name string) (bool, error) {
	root := os.Getenv("SystemRoot")
	if root == "" || !filepath.IsAbs(root) {
		return false, errors.New("SystemRoot is not an absolute path")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	err := exec.CommandContext(ctx, filepath.Join(root, "System32", "schtasks.exe"), "/query", "/tn", `\`+name).Run()
	if err == nil {
		return true, nil
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 1 && ctx.Err() == nil {
		return false, nil
	}
	return false, err
}
