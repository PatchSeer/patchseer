package delivery

import (
	"testing"

	"github.com/patchseer/patchseer/internal/legacy"
)

func envOf(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

// Sharing design §3.8: the new variable wins; the old one is read only while the new one is empty,
// and PushUsesLegacy says so, so push-test can tell the user to rename it.
func TestPushAddressPrefersNewVariable(t *testing.T) {
	const newAddr, oldAddr = "https://ntfy.example/new-topic", "https://ntfy.example/old-topic"
	both := envOf(map[string]string{"PATCHSEER_PUSH_URL": newAddr, legacy.PushVariable: oldAddr})
	if addr, state := PushAddress(both); addr != newAddr || state != "on" {
		t.Errorf("both set: got %q %q, want the new address", addr, state)
	}
	if PushUsesLegacy(both) {
		t.Error("both set: PushUsesLegacy true, want false (the new variable is the one in use)")
	}
	oldOnly := envOf(map[string]string{legacy.PushVariable: oldAddr})
	if addr, state := PushAddress(oldOnly); addr != oldAddr || state != "on" {
		t.Errorf("old only: got %q %q, want the old address", addr, state)
	}
	if !PushUsesLegacy(oldOnly) {
		t.Error("old only: PushUsesLegacy false, want true")
	}
	if _, state := PushAddress(envOf(nil)); state != "off" {
		t.Errorf("both empty: state %q, want off", state)
	}
	if PushUsesLegacy(envOf(nil)) {
		t.Error("both empty: PushUsesLegacy true, want false")
	}
}
