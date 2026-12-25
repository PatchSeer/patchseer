//go:build !windows

package main

// consoleWindow: the scanner runs on Windows; elsewhere the window is not known.
func consoleWindow() string { return "unknown" }
