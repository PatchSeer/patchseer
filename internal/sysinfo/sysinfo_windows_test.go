//go:build windows

package sysinfo

import (
	"testing"
	"time"
)

func TestPeakMemoryIsPlausible(t *testing.T) {
	mb, err := PeakMemoryMB()
	if err != nil || mb <= 0 || mb > 10000 {
		t.Fatalf("PeakMemoryMB = %v, %v", mb, err)
	}
}

func TestAwakeClockAdvances(t *testing.T) {
	a, err := AwakeClock()
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	b, _ := AwakeClock()
	if b <= a {
		t.Fatalf("awake clock did not advance: %v -> %v", a, b)
	}
}
