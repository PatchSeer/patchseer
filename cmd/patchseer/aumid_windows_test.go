package main

import (
	"fmt"
	"os"
	"testing"

	"golang.org/x/sys/windows/registry"
)

// The real key is never touched here: this PC may have PatchSeer installed.
func TestRegisterAndUnregisterOneKey(t *testing.T) {
	const parent = `Software\Classes\AppUserModelId\`
	id, sibling := fmt.Sprintf("PatchSeer-test-%d", os.Getpid()), fmt.Sprintf("PatchSeer-test-%d-other", os.Getpid())
	t.Cleanup(func() {
		registry.DeleteKey(registry.CURRENT_USER, parent+id)
		registry.DeleteKey(registry.CURRENT_USER, parent+sibling)
	})
	for range 2 { // installing again is the same
		if err := registerAppID(parent + id); err != nil {
			t.Fatal(err)
		}
	}
	if err := registerAppID(parent + sibling); err != nil {
		t.Fatal(err)
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, parent+id, registry.QUERY_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	name, _, err := k.GetStringValue("DisplayName")
	k.Close()
	if err != nil || name != "PatchSeer" {
		t.Errorf("DisplayName %q %v", name, err)
	}
	if removed, err := unregisterAppID(parent + id); !removed || err != nil {
		t.Errorf("removed %v, %v", removed, err)
	}
	if removed, err := unregisterAppID(parent + id); removed || err != nil {
		t.Errorf("a second time: removed %v, %v", removed, err)
	}
	k, err = registry.OpenKey(registry.CURRENT_USER, parent+sibling, registry.QUERY_VALUE)
	if err != nil {
		t.Fatal("another program's key is gone:", err)
	}
	k.Close()
}
