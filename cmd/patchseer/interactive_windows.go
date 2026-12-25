//go:build windows

package main

import (
	"os"

	"golang.org/x/sys/windows"
)

// isInteractive: standard input is a console (a person typing), not a pipe, a file or a task.
func isInteractive() bool {
	var mode uint32
	return windows.GetConsoleMode(windows.Handle(os.Stdin.Fd()), &mode) == nil
}
