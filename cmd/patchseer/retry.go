package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"time"

	"github.com/patchseer/patchseer/internal/runner"
)

// maxAttempts is how many runs one scheduled start may make: a scheduled run makes up for the slots
// it slept through, at most a day's worth; a run by hand is the user's, who sees its outcome
// (Question 87).
func maxAttempts(scheduled bool) int {
	if scheduled {
		return len(runner.SlotHours)
	}
	return 1
}

// retryArgs says whether a run that has ended must run again, and with which arguments. Spec §3.2a
// says "the next run redoes the work", but a run frozen by sleep keeps Task Scheduler from starting
// the slots it sleeps through (the task skips a slot while a run is going), so no next run comes
// (Question 87). A scheduled run that ended interrupted by sleep, with a slot passing while it ran,
// runs again as attempt+1, up to maxAttempts. The retry is a new process: the memory peak a run
// records is its process's lifetime peak, and a retry in the same process would record the frozen
// attempt's (final review, 2026-12-07). Times that do not parse are never retried on.
func retryArgs(st runner.Status, practice, scheduled bool, attempt int, loc *time.Location) ([]string, time.Time, bool) {
	if attempt >= maxAttempts(scheduled) || st.Outcome != "interrupted_by_sleep" {
		return nil, time.Time{}, false
	}
	start, err1 := time.Parse(time.RFC3339, st.StartedAt)
	end, err2 := time.Parse(time.RFC3339, st.FinishedAt)
	if err1 != nil || err2 != nil {
		return nil, time.Time{}, false
	}
	slot, ok := runner.SlotPassed(start, end, loc)
	if !ok {
		return nil, time.Time{}, false
	}
	args := []string{"run", "--scheduled", "--attempt", strconv.Itoa(attempt + 1)}
	if practice {
		args = append(args, "--practice")
	}
	return args, slot, true
}

// retryLine is the fixed line the console shows before a retry: the first slot slept through, its
// date, and which attempt follows.
func retryLine(slot time.Time, next int, loc *time.Location) string {
	s := slot.In(loc)
	return fmt.Sprintf("the run slept through the %s slot of %s; running again (attempt %d of %d)\n",
		s.Format("15:04"), s.Format("01-02"), next, maxAttempts(true))
}

// runAgain starts this program again with args, in the same console, waits for it, and returns its
// exit code. Only retryArgs builds args: fixed words and a number.
func runAgain(args []string, stdout, stderr io.Writer) int {
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintln(stderr, "could not run again:", err)
		return 3
	}
	cmd := exec.Command(exe, args...)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return exit.ExitCode()
		}
		fmt.Fprintln(stderr, "could not run again:", err)
		return 3
	}
	return 0
}
