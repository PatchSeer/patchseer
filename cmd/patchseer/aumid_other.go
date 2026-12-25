//go:build !windows

package main

import "errors"

func registerPopups() error { return errors.New("pop-ups need Windows") }

func removePopups() (bool, error) { return false, nil }
