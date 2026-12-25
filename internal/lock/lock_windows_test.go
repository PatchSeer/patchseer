//go:build windows

package lock

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestSecondAcquireIsHeldAndHolderIsReadable(t *testing.T) {
	p := filepath.Join(t.TempDir(), "run.lock")
	a, err := Acquire(p, "pid 111, started 2026-10-15T07:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Acquire(p, "pid 222"); !errors.Is(err, ErrHeld) {
		t.Fatalf("second Acquire err = %v, want ErrHeld", err)
	}
	if h := Holder(p); !strings.Contains(h, "pid 111") {
		t.Fatalf("Holder = %q, want the first run's note", h)
	}
	if err := a.Release(); err != nil {
		t.Fatal(err)
	}
	b, err := Acquire(p, "pid 333")
	if err != nil {
		t.Fatalf("after Release, Acquire err = %v", err)
	}
	b.Release()
}

// A crash closes the process's handles; closing the handle without Release must free the lock.
func TestClosedHandleFreesTheLock(t *testing.T) {
	p := filepath.Join(t.TempDir(), "run.lock")
	a, err := Acquire(p, "pid 1")
	if err != nil {
		t.Fatal(err)
	}
	a.f.Close() // simulate the OS closing handles at process death
	b, err := Acquire(p, "pid 2")
	if err != nil {
		t.Fatalf("lock not freed by a closed handle: %v", err)
	}
	b.Release()
}
