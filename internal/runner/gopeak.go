package runner

import (
	"runtime/metrics"
	"sync"
	"time"

	"github.com/patchseer/patchseer/internal/sysinfo"
)

// peakMemoryMB reads the process's working-set peak (its lifetime peak, so a later read is never
// lower). A variable so a test can see when it is read.
var peakMemoryMB = sysinfo.PeakMemoryMB

// goPeakEvery is how often a run samples Go's own memory. runtime/metrics reads it without
// stopping the program, so a sample costs microseconds.
const goPeakEvery = 20 * time.Millisecond

// startGoPeak samples Go's own memory (all it has mapped, less what it gave back to Windows) until
// the returned function is called, which returns the highest sample in MB. Beside the working-set
// peak it splits a run's memory into Go's and what lay outside Go (spec §3.4, 2026-11-08: the extra
// above the soft limit was 10-64 MB on real runs, and nothing recorded which side it was on). A
// short spike between two samples can be missed, so it is a floor of Go's true peak. It samples
// once at the start and once at the stop, so it never returns 0 for a run it watched (hard rule 7).
// Calling the stop function again returns the same value.
func startGoPeak(every time.Duration) func() float64 {
	samples := []metrics.Sample{{Name: "/memory/classes/total:bytes"}, {Name: "/memory/classes/heap/released:bytes"}}
	read := func() float64 {
		metrics.Read(samples)
		return float64(samples[0].Value.Uint64()-samples[1].Value.Uint64()) / (1 << 20)
	}
	peak := read()
	done, finished := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(finished)
		tick := time.NewTicker(every)
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-tick.C:
				peak = max(peak, read())
			}
		}
	}()
	var once sync.Once
	return func() float64 {
		once.Do(func() {
			close(done)
			<-finished
			peak = max(peak, read())
		})
		return peak
	}
}
