//go:build !windows

package main

import "errors"

// currentUserSID: the scheduled task is Task Scheduler's, so Windows only.
func currentUserSID() (string, error) {
	return "", errors.New("the scheduled task is Windows only")
}
