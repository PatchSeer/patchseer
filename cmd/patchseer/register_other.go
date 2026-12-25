//go:build !windows

package main

import "errors"

// registerTask: the scheduled task is a Windows one; elsewhere install refuses (fail closed).
func registerTask([]byte) error { return errors.New("scheduled tasks are registered on Windows only") }

// deleteTask: the scheduled task is a Windows one; elsewhere uninstall refuses (fail closed).
func deleteTask() error { return errors.New("scheduled tasks are removed on Windows only") }
