//go:build windows

package main

import "golang.org/x/sys/windows"

// currentUserSID is this account's security ID, the scheduled task's principal.
func currentUserSID() (string, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String(), nil
}
