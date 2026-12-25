package main

import (
	"slices"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/runner"
)

// A retry is a new process (final review, Important 1): the memory peak a run records is the
// process's own lifetime peak, so a retry in the same process would record the frozen attempt's.
func TestRetryArgs(t *testing.T) {
	loc, err := time.LoadLocation("America/Denver")
	if err != nil {
		t.Fatal(err)
	}
	at := func(d, h, m int) string { return time.Date(2026, 11, d, h, m, 0, 0, loc).UTC().Format(time.RFC3339) }
	st := func(outcome, start, end string) runner.Status {
		return runner.Status{Outcome: outcome, StartedAt: start, FinishedAt: end}
	}
	swallowed := st("interrupted_by_sleep", at(26, 4, 24), at(27, 20, 8))
	cases := []struct {
		name                string
		st                  runner.Status
		practice, scheduled bool
		attempt             int
		want                []string
	}{
		{"swallowed, attempt 1: attempt 2", swallowed, false, true, 1, []string{"run", "--scheduled", "--attempt", "2"}},
		{"swallowed, practice: stays practice", swallowed, true, true, 2, []string{"run", "--scheduled", "--attempt", "3", "--practice"}},
		{"swallowed, attempt 4: the cap", swallowed, false, true, 4, nil},
		{"swallowed, past the cap", swallowed, false, true, 9, nil},
		{"a run by hand never retries", swallowed, false, false, 1, nil},
		{"interrupted with no slot inside", st("interrupted_by_sleep", at(30, 4, 17), at(30, 4, 58)), false, true, 1, nil},
		{"ok", st("ok", at(27, 20, 8), at(27, 20, 12)), false, true, 1, nil},
		{"offline", st("offline", at(26, 4, 24), at(27, 20, 8)), false, true, 1, nil},
		{"times that do not parse", st("interrupted_by_sleep", "soon", "later"), false, true, 1, nil},
	}
	for _, c := range cases {
		args, slot, ok := retryArgs(c.st, c.practice, c.scheduled, c.attempt, loc)
		if !slices.Equal(args, c.want) || ok != (c.want != nil) {
			t.Errorf("%s: retryArgs = %q, %v; want %q", c.name, args, ok, c.want)
		}
		if ok && !slot.Equal(time.Date(2026, 11, 26, 7, 0, 0, 0, loc)) {
			t.Errorf("%s: slot %v; want 11-26 07:00", c.name, slot)
		}
	}
}

func TestRetryLine(t *testing.T) {
	loc, _ := time.LoadLocation("America/Denver")
	got := retryLine(time.Date(2026, 11, 26, 7, 0, 0, 0, loc), 2, loc)
	if want := "the run slept through the 07:00 slot of 11-26; running again (attempt 2 of 4)\n"; got != want {
		t.Errorf("retryLine = %q; want %q", got, want)
	}
}

func TestMaxAttempts(t *testing.T) {
	if maxAttempts(true) != 4 || maxAttempts(false) != 1 {
		t.Errorf("maxAttempts(true) = %d, maxAttempts(false) = %d; want 4, 1", maxAttempts(true), maxAttempts(false))
	}
}
