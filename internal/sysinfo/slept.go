// Package sysinfo measures the run itself: peak memory (spec §9) and sleep during a run (§3.2a).
package sysinfo

import "time"

// Slept is how long the machine slept between two observations: wall-clock time minus awake
// time. Never negative (small clock noise is ignored).
func Slept(wall0, wall1 time.Time, awake0, awake1 time.Duration) time.Duration {
	d := wall1.Round(0).Sub(wall0.Round(0)) - (awake1 - awake0) // Round(0): use the wall clock
	if d < 0 {
		return 0
	}
	return d
}
