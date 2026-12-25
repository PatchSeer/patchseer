package runner

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/state"
)

// Milestone 5, Question 78: the deployment check (spec §10) needs a status the scheduled task
// wrote, not a hand run's, so every status says who launched the run. Read from the file on disk:
// that is what a health checker reads.
func TestLaunchedByIsRecorded(t *testing.T) {
	rd := []inventory.Reader{fakeReader{inventory.Result{Reader: "programs", Present: true, Count: 2, Items: []inventory.Item{prog("A"), prog("B")}}}}
	onDisk := func(t *testing.T, dir string) string {
		t.Helper()
		var st struct {
			LaunchedBy string `json:"launched_by"`
		}
		if found, err := state.ReadJSON(filepath.Join(dir, "status.json"), &st); !found || err != nil {
			t.Fatalf("status.json: found %v, err %v", found, err)
		}
		return st.LaunchedBy
	}

	p := setup(t)
	if _, err := Run(context.Background(), p, rd, fixedClock(time.Second, time.Second), "test"); err != nil {
		t.Fatal(err)
	}
	if got := onDisk(t, p.State); got != LaunchedByHand || LaunchedByHand != "hand" {
		t.Fatalf("a run with no launcher named: launched_by %q, want hand", got)
	}

	p = setup(t)
	env := Env{Readers: rd, Clock: fixedClock(time.Second, time.Second), LaunchedBy: LaunchedBySchedule}
	if _, err := RunWith(context.Background(), p, env, "test"); err != nil {
		t.Fatal(err)
	}
	if got := onDisk(t, p.State); got != LaunchedBySchedule || LaunchedBySchedule != "schedule" {
		t.Fatalf("a run started by the task: launched_by %q, want schedule", got)
	}
}
