//go:build windows

// Package lock is the single-instance lock (spec §8.3): an operating-system lock on an open file,
// released by Windows when the handle closes, including on a crash or power loss.
package lock

import (
	"errors"
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/windows"
)

const (
	lockfileFailImmediately = 0x00000001        // LOCKFILE_FAIL_IMMEDIATELY (Microsoft docs)
	lockfileExclusiveLock   = 0x00000002        // LOCKFILE_EXCLUSIVE_LOCK
	errLockViolation        = syscall.Errno(33) // ERROR_LOCK_VIOLATION
	// The locked byte sits far past the holder note, so other processes can still READ the note.
	lockOffset = 1 << 30
)

var ErrHeld = errors.New("another run holds the lock")

type Lock struct{ f *os.File }

func Acquire(path, holderNote string) (*Lock, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	ol := windows.Overlapped{Offset: lockOffset}
	err = windows.LockFileEx(windows.Handle(f.Fd()), lockfileExclusiveLock|lockfileFailImmediately, 0, 1, 0, &ol)
	if err != nil {
		f.Close()
		if errors.Is(err, errLockViolation) {
			return nil, ErrHeld
		}
		return nil, fmt.Errorf("lock %s: %w", path, err)
	}
	if err := f.Truncate(0); err == nil {
		_, _ = f.WriteAt([]byte(holderNote), 0)
	}
	return &Lock{f: f}, nil
}

func (l *Lock) Release() error {
	ol := windows.Overlapped{Offset: lockOffset}
	uerr := windows.UnlockFileEx(windows.Handle(l.f.Fd()), 0, 1, 0, &ol)
	return errors.Join(uerr, l.f.Close())
}

// Holder returns the note of the run that holds (or last held) the lock; "" if unreadable.
func Holder(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(b)
}
