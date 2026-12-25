package main

import (
	"errors"

	"golang.org/x/sys/windows/registry"

	"github.com/patchseer/patchseer/internal/popup"
)

// registerPopups registers PatchSeer as a sender of Windows pop-ups for this account: one registry
// key, holding the name a pop-up shows (hard rule 2's amendment; pop-ups plan, Task 5).
func registerPopups() error { return registerAppID(popup.AppIDKey) }

// removePopups removes exactly that key, and says whether it was there.
func removePopups() (bool, error) { return unregisterAppID(popup.AppIDKey) }

func registerAppID(path string) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, path, registry.SET_VALUE)
	if err != nil {
		return err
	}
	if err := k.SetStringValue("DisplayName", "PatchSeer"); err != nil {
		k.Close()
		return err
	}
	return k.Close()
}

// unregisterAppID: Windows refuses to delete a key that holds other keys, so nothing below it that
// PatchSeer did not make can go with it.
func unregisterAppID(path string) (bool, error) {
	err := registry.DeleteKey(registry.CURRENT_USER, path)
	if errors.Is(err, registry.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}
