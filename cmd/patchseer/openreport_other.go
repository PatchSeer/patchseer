//go:build !windows

package main

import (
	"os/exec"
	"runtime"
)

// openReport hands the report file to the operating system. It is not a server, and it is not
// given a URL: the only argument is the file this command just wrote.
func openReport(path string) error {
	if runtime.GOOS == "darwin" {
		return exec.Command("open", path).Start()
	}
	return exec.Command("xdg-open", path).Start()
}
