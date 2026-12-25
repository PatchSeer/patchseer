//go:build !windows

package main

// isInteractive: the scanner runs on Windows; elsewhere ack refuses (fail closed).
func isInteractive() bool { return false }
