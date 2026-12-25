//go:build !windows

package main

import "errors"

// taskExists: the scheduled task is a Windows one; elsewhere the question cannot be answered, so
// migrate refuses (fail closed).
func taskExists(string) (bool, error) {
	return false, errors.New("scheduled tasks are checked on Windows only")
}
