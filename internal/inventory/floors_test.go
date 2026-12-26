package inventory

import (
	"strings"
	"testing"
	"time"
)

func TestFloorResetsOnlyWhenUnitsChange(t *testing.T) { // Review Focus 4, Question 43
	fl := Floors{"python_envs": {Min: 50, SetFrom: 100, SetAt: "2026-10-23T07:00:00Z", Units: 3}}
	// One of three environments deleted: the count halves, the units fall, the floor is re-set.
	v, nf := Evaluate(Result{Reader: "python_envs", Present: true, Count: 40, Units: 2}, fl, nil, now)
	if v.Status != "ok" || v.Floor != 20 || v.Units != 2 || !strings.Contains(v.Detail, "floor re-set: 2 units read, 3 before") {
		t.Fatalf("units fell: %+v", v)
	}
	if nf["python_envs"].Min != 20 || nf["python_envs"].SetFrom != 40 || nf["python_envs"].Units != 2 {
		t.Fatalf("floor after reset: %+v", nf["python_envs"])
	}
	// The same environments, half the packages: a breakage, the floor stands.
	if v, _ := Evaluate(Result{Reader: "python_envs", Present: true, Count: 40, Units: 3}, fl, nil, now); v.Status != "below_floor" || v.Floor != 50 {
		t.Fatalf("units unchanged: %+v", v)
	}
	// Units present but nothing parsed is still a failure, re-set or not.
	if v, _ := Evaluate(Result{Reader: "python_envs", Present: true, Count: 0, Units: 2}, fl, nil, now); v.Status != "below_floor" {
		t.Fatalf("zero with units: %+v", v)
	}
	// A reader without containers is unchanged.
	fl2 := Floors{"programs": {Min: 88, SetFrom: 176, SetAt: "2026-10-15T07:00:00Z"}}
	if v, nf := Evaluate(Result{Reader: "programs", Present: true, Count: 90}, fl2, nil, now); v.Status != "ok" || nf["programs"].Min != 88 {
		t.Fatalf("no units: %+v %+v", v, nf)
	}
}

// Milestone 3e, Task 13 (3d minor M1): units that fell because a container could not be read are
// not a changed set of containers: the floor stands.
func TestFloorKeepsWhenUnitsFellBecauseOfUnread(t *testing.T) {
	fl := Floors{"python_envs": {Min: 50, SetFrom: 100, SetAt: "2026-10-23T07:00:00Z", Units: 3}}
	v, nf := Evaluate(Result{Reader: "python_envs", Present: true, Count: 40, Units: 2, Unread: 1}, fl, nil, now)
	if nf["python_envs"].Min != 50 || nf["python_envs"].Units != 3 || strings.Contains(v.Detail, "floor re-set") {
		t.Fatalf("verdict %+v floor %+v", v, nf["python_envs"])
	}
}

// Final review I2: a floor written before milestone 3d has no units. It learns them from the first
// run that reports them (min and set_from unchanged), so the next change of units re-sets it.
func TestFloorWithoutUnitsLearnsThem(t *testing.T) {
	old := Floors{"lockfiles": {Min: 207, SetFrom: 414, SetAt: "2026-10-15T07:00:00Z"}}
	v, fl := Evaluate(Result{Reader: "lockfiles", Present: true, Count: 414, Units: 9}, old, nil, now)
	if v.Status != "ok" || v.Detail != "" || fl["lockfiles"] != (Floor{Min: 207, SetFrom: 414, SetAt: "2026-10-15T07:00:00Z", Units: 9}) {
		t.Fatalf("verdict %+v floor %+v", v, fl["lockfiles"])
	}
	if old["lockfiles"].Units != 0 {
		t.Fatal("the caller's floors were changed in place")
	}
	// One project deleted: 8 lockfiles, the count well below the old floor: re-set, not a failure.
	if v, fl := Evaluate(Result{Reader: "lockfiles", Present: true, Count: 150, Units: 8}, fl, nil, now); v.Status != "ok" || fl["lockfiles"].Min != 75 {
		t.Fatalf("after learning: %+v %+v", v, fl["lockfiles"])
	}
}

func TestFirstFloorRecordsItsUnits(t *testing.T) {
	_, f := Evaluate(Result{Reader: "lockfiles", Present: true, Count: 414, Units: 9}, Floors{}, nil, now)
	if f["lockfiles"].Units != 9 || f["lockfiles"].Min != 207 {
		t.Fatalf("%+v", f["lockfiles"])
	}
}

var now = time.Date(2026, 10, 15, 7, 0, 0, 0, time.UTC)

func TestFirstRunZeroWhilePresentIsBelowFloor(t *testing.T) {
	v, f := Evaluate(Result{Reader: "brave", Present: true, Count: 0}, Floors{}, nil, now)
	if v.Status != "below_floor" || len(f) != 0 {
		t.Fatalf("got %+v floors %v", v, f)
	}
}

func TestFirstRunSetsFloorToHalf(t *testing.T) {
	v, f := Evaluate(Result{Reader: "programs", Present: true, Count: 176}, Floors{}, nil, now)
	if v.Status != "ok" || f["programs"].Min != 88 || f["programs"].SetFrom != 176 {
		t.Fatalf("got %+v floors %+v", v, f)
	}
}

func TestFloorMinimumIsOne(t *testing.T) {
	_, f := Evaluate(Result{Reader: "windows", Present: true, Count: 1}, Floors{}, nil, now)
	if f["windows"].Min != 1 {
		t.Fatalf("floor = %d, want 1", f["windows"].Min)
	}
}

func TestBelowExistingFloorFails(t *testing.T) {
	fl := Floors{"programs": {Min: 88, SetFrom: 176, SetAt: "2026-10-15T07:00:00Z"}}
	v, _ := Evaluate(Result{Reader: "programs", Present: true, Count: 12}, fl, nil, now)
	if v.Status != "below_floor" || v.Floor != 88 {
		t.Fatalf("got %+v", v)
	}
}

func TestReaderErrorIsFailedNotZero(t *testing.T) {
	v, _ := Evaluate(Result{Reader: "winget", Present: true, Err: "winget not found"}, Floors{}, nil, now)
	if v.Status != "failed" || v.Detail != "winget not found" {
		t.Fatalf("got %+v", v)
	}
}

func TestNotPresentNeedsNoFloor(t *testing.T) {
	v, f := Evaluate(Result{Reader: "vscode", Present: false}, Floors{}, nil, now)
	if v.Status != "not_present" || len(f) != 0 {
		t.Fatalf("got %+v %v", v, f)
	}
}

// A config file that explicitly lists nothing ("plugins": {}, [], "mcpServers": {}) is the user's
// choice, not a reader seeing less than it should (milestone 1 review minor 9): status empty, and
// the floor is dropped, so adding entries later sets a new one.
func TestExplicitlyEmptyConfigIsEmptyNotBelowFloor(t *testing.T) {
	fl := Floors{"claude_plugins": {Min: 1, SetFrom: 2, SetAt: "2026-10-15T07:00:00Z"},
		"vscode": {Min: 3, SetFrom: 6, SetAt: "2026-10-15T07:00:00Z"}}
	v, f := Evaluate(Result{Reader: "claude_plugins", Present: true, Empty: true}, fl, map[string]int{"claude_plugins": 2}, now)
	if v.Status != "empty" || v.Detail != "the file lists no entries" {
		t.Fatalf("got %+v", v)
	}
	if _, kept := f["claude_plugins"]; kept || f["vscode"].Min != 3 {
		t.Fatalf("floors = %+v: the empty reader's floor must be dropped, the others kept", f)
	}
	if _, stillThere := fl["claude_plugins"]; !stillThere {
		t.Fatal("Evaluate changed the caller's floors map")
	}
	// The same zero without the evidence stays a failure, with a floor or on a first run.
	if v, _ := Evaluate(Result{Reader: "claude_plugins", Present: true}, fl, nil, now); v.Status != "below_floor" {
		t.Fatalf("zero without Empty: got %+v, want below_floor", v)
	}
	if v, _ := Evaluate(Result{Reader: "claude_plugins", Present: true}, Floors{}, nil, now); v.Status != "below_floor" {
		t.Fatalf("first-run zero without Empty: got %+v, want below_floor", v)
	}
	// Entries counted win over the flag.
	if v, _ := Evaluate(Result{Reader: "vscode", Present: true, Empty: true, Count: 6}, fl, nil, now); v.Status != "ok" {
		t.Fatalf("Empty with Count 6: got %+v, want ok", v)
	}
}

func TestDropByMoreThanHalfWarns(t *testing.T) {
	fl := Floors{"chrome": {Min: 1, SetFrom: 2, SetAt: "2026-10-15T07:00:00Z"}}
	v, _ := Evaluate(Result{Reader: "chrome", Present: true, Count: 4}, fl, map[string]int{"chrome": 10}, now)
	if v.Status != "dropped_by_half" {
		t.Fatalf("got %+v", v)
	}
	v, _ = Evaluate(Result{Reader: "chrome", Present: true, Count: 5}, fl, map[string]int{"chrome": 10}, now)
	if v.Status != "ok" {
		t.Fatalf("exactly half is not 'more than half': got %+v", v)
	}
}

// shrunk is one run of a list whose floor was set from 6.
func shrunk(count, unread int) Result {
	return Result{Reader: "vscode", Present: true, Count: count, Units: 1, Unread: unread}
}

var sixExtensions = Floors{"vscode": {Min: 3, SetFrom: 6, SetAt: "2026-10-15T07:00:00Z", Units: 1}}

// R12, 2026-12-25: four of six extensions uninstalled failed every scan for good. The scan
// fails for a day, which is long enough to see a reader that broke, and then takes the new number.
func TestShrunkListRecoversAfterADay(t *testing.T) {
	fl := sixExtensions
	for _, h := range []int{0, 6, 12, 18, 23} {
		var v Verdict
		if v, fl = Evaluate(shrunk(2, 0), fl, nil, now.Add(time.Duration(h)*time.Hour)); v.Status != "below_floor" || v.Floor != 3 {
			t.Fatalf("at %d hours: %+v", h, v)
		}
	}
	v, fl := Evaluate(shrunk(2, 0), fl, map[string]int{"vscode": 6}, now.Add(24*time.Hour))
	if v.Status != "ok" || v.Detail != "floor re-set: 2 found for a day, 6 before" || v.Floor != 1 {
		t.Fatalf("after a day: %+v", v)
	}
	if f := fl["vscode"]; f.Min != 1 || f.SetFrom != 2 || f.Units != 1 || f.BelowCount != 0 || f.BelowSince != "" {
		t.Fatalf("the new floor: %+v", f)
	}
	if sixExtensions["vscode"].BelowSince != "" {
		t.Fatal("the caller's floors were changed in place")
	}
}

func TestShrunkListThatKeepsMoving(t *testing.T) {
	fl := sixExtensions
	var v Verdict
	for i, n := range []int{2, 2, 1, 2, 2, 2, 2} { // the day starts again at 12 and at 18 hours
		if v, fl = Evaluate(shrunk(n, 0), fl, nil, now.Add(time.Duration(i*6)*time.Hour)); v.Status != "below_floor" {
			t.Fatalf("run %d: %+v", i, v)
		}
	}
	if v, _ = Evaluate(shrunk(2, 0), fl, nil, now.Add(42*time.Hour)); v.Status != "ok" {
		t.Fatalf("a day after the last change: %+v", v)
	}
	// Back to its old number in between: that day is over too.
	fl = sixExtensions
	_, fl = Evaluate(shrunk(2, 0), fl, nil, now)
	_, fl = Evaluate(shrunk(6, 0), fl, nil, now.Add(6*time.Hour))
	if v, _ = Evaluate(shrunk(2, 0), fl, nil, now.Add(30*time.Hour)); v.Status != "below_floor" {
		t.Fatalf("whole in between: %+v", v)
	}
	// A day that began in the future (a wrong clock) begins again now.
	fl = Floors{"vscode": {Min: 3, SetFrom: 6, Units: 1, BelowCount: 2, BelowSince: now.Add(30 * 24 * time.Hour).Format(time.RFC3339)}}
	_, fl = Evaluate(shrunk(2, 0), fl, nil, now)
	if v, _ = Evaluate(shrunk(2, 0), fl, nil, now.Add(24*time.Hour)); v.Status != "ok" {
		t.Fatalf("a day that began in the future: %+v", v)
	}
}

func TestZeroNeverBecomesTheFloor(t *testing.T) {
	fl := sixExtensions
	var v Verdict
	for d := 0; d < 10; d++ {
		if v, fl = Evaluate(shrunk(0, 0), fl, nil, now.Add(time.Duration(d)*24*time.Hour)); v.Status != "below_floor" || fl["vscode"].Min != 3 {
			t.Fatalf("day %d: %+v %+v", d, v, fl["vscode"])
		}
	}
	// Nothing found for a while is not part of a day with 2.
	_, fl = Evaluate(shrunk(2, 0), sixExtensions, nil, now)
	_, fl = Evaluate(shrunk(0, 0), fl, nil, now.Add(12*time.Hour))
	if v, _ = Evaluate(shrunk(2, 0), fl, nil, now.Add(24*time.Hour)); v.Status != "below_floor" {
		t.Fatalf("zero in between: %+v", v)
	}
}

// With something unread the day counts only while the same number stays unread, and the verdict keeps
// saying how many: a container that cannot be read now and then is not a shorter list.
func TestUnreadThatChangesStopsTheRecovery(t *testing.T) {
	fl := sixExtensions
	var v Verdict
	for d := 0; d < 5; d++ {
		if v, fl = Evaluate(shrunk(2, 1+d%2), fl, nil, now.Add(time.Duration(d)*24*time.Hour)); v.Status != "below_floor" {
			t.Fatalf("day %d: %+v", d, v)
		}
	}
	if v, fl = Evaluate(shrunk(2, 0), fl, nil, now.Add(5*24*time.Hour)); v.Status != "below_floor" {
		t.Fatalf("the day begins with the first run that read everything: %+v", v)
	}
	_, fl = Evaluate(shrunk(2, 1), sixExtensions, nil, now)
	if v, fl = Evaluate(shrunk(2, 1), fl, nil, now.Add(24*time.Hour)); v.Status != "ok" || v.Unread != 1 || fl["vscode"].Min != 1 {
		t.Fatalf("the same for a day: %+v %+v", v, fl["vscode"])
	}
}
