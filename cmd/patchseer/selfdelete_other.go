//go:build !windows

package main

import "errors"

// selfDelete: uninstall is a Windows command; elsewhere it fails closed.
func selfDelete(string, []string) error { return errors.New("only on Windows") }
