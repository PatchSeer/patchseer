package netgate

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestUpAfterRetries(t *testing.T) {
	calls := 0
	probe := func(context.Context) error {
		calls++
		if calls < 3 {
			return errors.New("no network")
		}
		return nil
	}
	var slept []time.Duration
	up, waited := Wait(context.Background(), probe, 3*time.Minute, 15*time.Second, func(d time.Duration) { slept = append(slept, d) })
	if !up || waited != 30*time.Second || calls != 3 || len(slept) != 2 {
		t.Fatalf("up=%v waited=%v calls=%d slept=%v", up, waited, calls, slept)
	}
}

func TestOfflineAfterMax(t *testing.T) {
	calls := 0
	probe := func(context.Context) error { calls++; return errors.New("no network") }
	up, waited := Wait(context.Background(), probe, 3*time.Minute, 15*time.Second, func(time.Duration) {})
	if up || waited != 3*time.Minute || calls != 13 {
		t.Fatalf("up=%v waited=%v calls=%d (want 13 probes over 3 minutes)", up, waited, calls)
	}
}
