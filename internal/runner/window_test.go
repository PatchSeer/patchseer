package runner

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/state"
)

// The installer milestone, Task 2: every scheduled run records whether it had a window and what
// settings.json asked for, so a hidden task that showed one is said on the report. A run by hand
// records neither: a person who typed the command has a window by definition.
func TestScheduledRunRecordsItsWindow(t *testing.T) {
	rd := []inventory.Reader{fakeReader{inventory.Result{Reader: "programs", Present: true, Count: 2, Items: []inventory.Item{prog("A"), prog("B")}}}}
	type onDisk struct {
		Window       *string `json:"window"`
		WindowWanted *string `json:"window_wanted"`
	}
	read := func(t *testing.T, dir string) onDisk {
		t.Helper()
		var st onDisk
		if found, err := state.ReadJSON(filepath.Join(dir, "status.json"), &st); !found || err != nil {
			t.Fatalf("status.json: found %v, err %v", found, err)
		}
		return st
	}

	p := setup(t)
	env := Env{Readers: rd, Clock: fixedClock(time.Second, time.Second), LaunchedBy: LaunchedBySchedule, Window: "none"}
	env.Settings.WindowHidden = true
	if _, err := RunWith(context.Background(), p, env, "test"); err != nil {
		t.Fatal(err)
	}
	st := read(t, p.State)
	if st.Window == nil || *st.Window != "none" || st.WindowWanted == nil || *st.WindowWanted != "hidden" {
		t.Fatalf("scheduled hidden run: window %v, wanted %v", st.Window, st.WindowWanted)
	}

	p = setup(t)
	env = Env{Readers: rd, Clock: fixedClock(time.Second, time.Second), LaunchedBy: LaunchedBySchedule, Window: "visible"}
	if _, err := RunWith(context.Background(), p, env, "test"); err != nil {
		t.Fatal(err)
	}
	st = read(t, p.State)
	if st.Window == nil || *st.Window != "visible" || st.WindowWanted == nil || *st.WindowWanted != "visible" {
		t.Fatalf("scheduled visible run: window %v, wanted %v", st.Window, st.WindowWanted)
	}

	p = setup(t)
	if _, err := Run(context.Background(), p, rd, fixedClock(time.Second, time.Second), "test"); err != nil {
		t.Fatal(err)
	}
	if st = read(t, p.State); st.Window != nil || st.WindowWanted != nil {
		t.Fatalf("a run by hand recorded a window: %v, %v", st.Window, st.WindowWanted)
	}
}
