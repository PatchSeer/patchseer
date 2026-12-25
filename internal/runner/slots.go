package runner

import "time"

// SlotHours are the local hours of the four daily runs (spec §3.2). The task's definition and the
// swallowed-slot rules read them from here; nothing else restates them.
var SlotHours = []int{1, 7, 13, 19}

// SlotPassed reports the first slot (an hour of SlotHours on a local date in loc) strictly after start
// and at or before end. A run started by a slot does not count its own slot. On the fall-back night
// the repeated hour is whichever of its two instants time.Date picks.
func SlotPassed(start, end time.Time, loc *time.Location) (time.Time, bool) {
	s, e := start.In(loc), end.In(loc)
	for d := time.Date(s.Year(), s.Month(), s.Day(), 0, 0, 0, 0, loc); !d.After(e); d = time.Date(d.Year(), d.Month(), d.Day()+1, 0, 0, 0, 0, loc) {
		for _, h := range SlotHours {
			slot := time.Date(d.Year(), d.Month(), d.Day(), h, 0, 0, 0, loc)
			if slot.After(start) && !slot.After(end) {
				return slot, true
			}
		}
	}
	return time.Time{}, false
}

// NextSlot is the first slot strictly after a time. Every local day has slots, so two days ahead
// always holds one.
func NextSlot(after time.Time, loc *time.Location) time.Time {
	slot, _ := SlotPassed(after, after.Add(48*time.Hour), loc)
	return slot
}
