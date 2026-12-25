package runner

import (
	"testing"
	"time"
)

func denver(t *testing.T) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation("America/Denver")
	if err != nil {
		t.Fatal(err)
	}
	return loc
}

func TestSlotPassed(t *testing.T) {
	loc := denver(t)
	at := func(d, h, m int) time.Time { return time.Date(2026, 11, d, h, m, 0, 0, loc) }
	cases := []struct {
		name       string
		start, end time.Time
		want       bool
		wantSlot   time.Time
	}{
		{"the 11-26 freeze: 04:24 to next day 20:08", at(26, 4, 24), at(27, 20, 8), true, at(26, 7, 0)},
		{"the 11-30 control: 04:17 to 04:58, no slot", at(30, 4, 17), at(30, 4, 58), false, time.Time{}},
		{"a run started by its own slot (13:00:02) to 13:40", at(18, 13, 0).Add(2 * time.Second), at(18, 13, 40), false, time.Time{}},
		{"a run started exactly on its slot (13:00:00) to 13:40", at(18, 13, 0), at(18, 13, 40), false, time.Time{}},
		{"the end exactly on a slot counts", at(18, 12, 50), at(18, 13, 0), true, at(18, 13, 0)},
		{"end before start is nothing", at(18, 14, 0), at(18, 13, 0), false, time.Time{}},
	}
	for _, c := range cases {
		got, ok := SlotPassed(c.start, c.end, loc)
		if ok != c.want || !got.Equal(c.wantSlot) {
			t.Errorf("%s: SlotPassed = %v, %v; want %v, %v", c.name, got, ok, c.wantSlot, c.want)
		}
	}
}

func TestSlotPassedAcrossDays(t *testing.T) {
	loc := denver(t)
	got, ok := SlotPassed(time.Date(2026, 11, 26, 5, 0, 0, 0, loc), time.Date(2026, 11, 29, 6, 0, 0, 0, loc), loc)
	if want := time.Date(2026, 11, 26, 7, 0, 0, 0, loc); !ok || !got.Equal(want) {
		t.Errorf("SlotPassed = %v, %v; want %v, true", got, ok, want)
	}
	// Only a slot on a later date than the start: 19:30 to the next day's 01:00.
	got, ok = SlotPassed(time.Date(2026, 11, 26, 19, 30, 0, 0, loc), time.Date(2026, 11, 27, 1, 0, 0, 0, loc), loc)
	if want := time.Date(2026, 11, 27, 1, 0, 0, 0, loc); !ok || !got.Equal(want) {
		t.Errorf("SlotPassed over midnight = %v, %v; want %v, true", got, ok, want)
	}
}

// 2026-11-01 is the fall-back night in Denver: 01:00 happens twice (MDT, then MST).
func TestSlotPassedFallBack(t *testing.T) {
	loc := denver(t)
	start := time.Date(2026, 11, 1, 0, 30, 0, 0, loc)    // 00:30 MDT
	end := time.Date(2026, 11, 1, 8, 30, 0, 0, time.UTC) // 01:30 MST, after the repeat
	if _, ok := SlotPassed(start, end, loc); !ok {
		t.Error("the 01:00 slot on the fall-back night was not found")
	}
}

func TestNextSlot(t *testing.T) {
	loc := denver(t)
	at := func(mo time.Month, d, h, m, s int) time.Time { return time.Date(2026, mo, d, h, m, s, 0, loc) }
	cases := []struct {
		name        string
		after, want time.Time
	}{
		{"the 19:00 run ends at 19:05: tomorrow 01:00", at(12, 9, 19, 5, 0), at(12, 10, 1, 0, 0)},
		{"exactly on a slot: the one after it", at(12, 9, 1, 0, 0), at(12, 9, 7, 0, 0)},
		{"just before a slot", at(12, 9, 12, 59, 59), at(12, 9, 13, 0, 0)},
		{"New Year's Eve", at(12, 31, 23, 30, 0), time.Date(2027, 1, 1, 1, 0, 0, 0, loc)},
		{"the spring-forward night (2 a.m. does not exist)", time.Date(2027, 3, 14, 1, 30, 0, 0, loc), time.Date(2027, 3, 14, 7, 0, 0, 0, loc)},
	}
	for _, c := range cases {
		if got := NextSlot(c.after, loc); !got.Equal(c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
	// A time in another zone is judged on the local clock: 02:05 UTC on the 10th is 19:05 on the 9th.
	if got := NextSlot(time.Date(2026, 12, 10, 2, 5, 0, 0, time.UTC), loc); !got.Equal(at(12, 10, 1, 0, 0)) {
		t.Errorf("a UTC time: got %v", got)
	}
}
