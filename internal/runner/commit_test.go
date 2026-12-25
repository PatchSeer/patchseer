package runner

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/state"
)

// 3b minor m10: the commit writes eight files and is not one unit. The pending push is written
// first, so a write failing after it leaves the push to be retried, never lost.
func TestCommitWritesDeliveryFirst(t *testing.T) {
	p := setup(t)
	os.MkdirAll(p.State, 0o700)
	// findings.json is a folder: its write fails
	if err := os.MkdirAll(filepath.Join(p.State, "findings.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	m := &matchState{p: p, delivery: DeliveryState{PendingPush: 1}, store: findings.Store{}}
	if err := m.commit(); err == nil {
		t.Fatal("a write that fails must stop the commit with an error")
	}
	var d DeliveryState
	if found, err := state.ReadJSON(filepath.Join(p.State, "delivery.json"), &d); !found || err != nil || d.PendingPush != 1 {
		t.Fatalf("delivery.json found %v err %v pending %d: the pending push was lost", found, err, d.PendingPush)
	}
}
