package inventory

import (
	"fmt"
	"maps"
	"time"
)

type Floor struct {
	Min     int    `json:"min"`
	SetFrom int    `json:"set_from"`
	SetAt   string `json:"set_at"`
	// Units is the containers the floor was set from (Result.Units); 0 for a reader without them.
	Units int `json:"units,omitempty"`
}

type Floors map[string]Floor

type Verdict struct {
	Reader  string         `json:"reader"`
	Status  string         `json:"status"` // ok | not_present | empty | failed | below_floor | dropped_by_half
	Count   int            `json:"count"`
	Floor   int            `json:"floor"`
	Detail  string         `json:"detail,omitempty"`
	Skipped map[string]int `json:"skipped,omitempty"`
	Units   int            `json:"units,omitempty"`
	Unread  int            `json:"unread,omitempty"`
}

// Evaluate applies spec §4.1. A reader whose thing is present and that has no floor yet gets one
// at half its first count (minimum 1); a first-run zero is already a failure. A floor set from a
// different number of containers (a project or environment deleted or added) is re-set from this
// run's count, and the verdict says so, only on a run with nothing unread; the same containers
// with fewer entries keep the floor (Question 43).
func Evaluate(r Result, floors Floors, previous map[string]int, now time.Time) (Verdict, Floors) {
	v := Verdict{Reader: r.Reader, Count: r.Count, Skipped: r.Skipped, Units: r.Units, Unread: r.Unread}
	if r.Err != "" {
		v.Status, v.Detail = "failed", r.Err
		return v, floors
	}
	if !r.Present {
		v.Status = "not_present"
		return v, floors
	}
	if r.Empty && r.Count == 0 { // the user's list is explicitly empty: no floor to meet
		v.Status, v.Detail = "empty", "the file lists no entries"
		if _, has := floors[r.Reader]; has { // adding entries later sets a new floor
			next := maps.Clone(floors)
			delete(next, r.Reader)
			floors = next
		}
		return v, floors
	}
	f, has := floors[r.Reader]
	if has && f.Units == 0 && r.Units > 0 {
		// A floor written before milestone 3d has no units: it learns them now, unchanged
		// otherwise, so the next change of units re-sets it (final review I2).
		f.Units = r.Units
		next := maps.Clone(floors)
		next[r.Reader] = f
		floors = next
	}
	reset := ""
	// Units that changed on a run with something unread may be a container that could not be read,
	// not one deleted: the floor stands (3d minor M1).
	if has && f.Units > 0 && r.Units > 0 && r.Units != f.Units && r.Unread == 0 {
		reset = fmt.Sprintf("floor re-set: %d units read, %d before", r.Units, f.Units)
		f = Floor{Min: max(1, r.Count/2), SetFrom: r.Count, SetAt: now.UTC().Format(time.RFC3339), Units: r.Units}
		next := maps.Clone(floors)
		next[r.Reader] = f
		floors = next
	}
	if !has {
		if r.Count == 0 {
			v.Status, v.Detail = "below_floor", "found 0 on its first run although what it reads is present"
			return v, floors
		}
		f = Floor{Min: max(1, r.Count/2), SetFrom: r.Count, SetAt: now.UTC().Format(time.RFC3339), Units: r.Units}
		next := maps.Clone(floors)
		if next == nil {
			next = Floors{}
		}
		next[r.Reader] = f
		floors = next
	}
	v.Floor = f.Min
	if r.Count < f.Min {
		v.Status = "below_floor"
		v.Detail = withReset(fmt.Sprintf("found %d, floor is %d (set from %d on %.10s)", r.Count, f.Min, f.SetFrom, f.SetAt), reset)
		return v, floors
	}
	if p, ok := previous[r.Reader]; ok && p > 0 && r.Count*2 < p {
		v.Status, v.Detail = "dropped_by_half", withReset(fmt.Sprintf("found %d, previous run %d", r.Count, p), reset)
		return v, floors
	}
	v.Status, v.Detail = "ok", reset
	return v, floors
}

// withReset adds the re-set note to a detail.
func withReset(detail, reset string) string {
	if reset == "" {
		return detail
	}
	return detail + "; " + reset
}
