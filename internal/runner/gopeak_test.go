package runner

import (
	"runtime"
	"runtime/debug"
	"testing"
	"time"
)

// 2026-11-08: Go's own peak, sampled, so a run near the 150 MB bound can be split into
// what Go held and what lay outside it. It is a peak: memory given back before the end still counts.
func TestGoPeakSeesMemoryAlreadyGivenBack(t *testing.T) {
	stop := startGoPeak(time.Millisecond)
	b := make([]byte, 64<<20)
	for i := 0; i < len(b); i += 4096 {
		b[i] = 1
	}
	time.Sleep(40 * time.Millisecond)
	runtime.KeepAlive(b)
	b = nil
	runtime.GC()
	debug.FreeOSMemory()
	time.Sleep(10 * time.Millisecond)
	peak := stop()
	if peak < 64 {
		t.Fatalf("Go peak = %.1f MB after holding 64 MB, want at least 64", peak)
	}
	if again := stop(); again != peak {
		t.Fatalf("a second stop gave %.1f, want the same %.1f", again, peak)
	}
}

// Hard rule 7: a sampler stopped before its first tick has still looked once.
func TestGoPeakMeasuresEvenWhenStoppedAtOnce(t *testing.T) {
	stop := startGoPeak(time.Hour)
	if peak := stop(); peak <= 0 {
		t.Fatalf("Go peak = %.1f, want a measured value", peak)
	}
}
