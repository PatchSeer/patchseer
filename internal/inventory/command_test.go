package inventory

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func cmdExe(t *testing.T) string {
	p := filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
	if _, err := os.Stat(p); err != nil {
		t.Skip("cmd.exe not available")
	}
	return p
}

// pingExe is a program that waits (ping -n 30 takes about 29 s) without starting a child of its own,
// so stopping it closes its output at once. Through cmd.exe, the child ping kept the pipe open and
// the stop took the full 5 s WaitDelay. Missing, it fails rather than skips: a skipped timeout guard
// would pass having examined nothing (hard rule 7).
func pingExe(t *testing.T) string {
	p := filepath.Join(os.Getenv("SystemRoot"), "System32", "ping.exe")
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("ping.exe not found (%v): the timeout guards need a program that waits", err)
	}
	return p
}

func TestRunCommandReturnsOutput(t *testing.T) {
	out, err := runCommand(context.Background(), cmdExe(t), "/c", "echo hello")
	if err != nil || !strings.Contains(string(out), "hello") {
		t.Fatalf("out=%q err=%v", out, err)
	}
}

func TestRunCommandRejectsRelativePath(t *testing.T) {
	if _, err := runCommand(context.Background(), "cmd.exe", "/c", "echo x"); err == nil {
		t.Fatal("a relative executable path must be refused (no PATH lookup)")
	}
}

func TestRunCommandNonZeroExitIsAnError(t *testing.T) {
	_, err := runCommand(context.Background(), cmdExe(t), "/c", "exit 7")
	if err == nil || !strings.Contains(err.Error(), "cmd.exe") {
		t.Fatalf("err = %v, want an error naming cmd.exe", err)
	}
}

// A command the limit stops is named as timed out, never by the exit code the kill leaves: Go kills
// with exit code 1, which read as winget failing on its own and sent the user to accept an agreement
// (2026-10-27, winget stopped at 60 s while refreshing a stale source).
func TestRunCommandTimeoutIsNamed(t *testing.T) {
	old := commandTimeout
	commandTimeout = 300 * time.Millisecond
	t.Cleanup(func() { commandTimeout = old })
	start := time.Now()
	_, err := runCommand(context.Background(), pingExe(t), "-n", "30", "127.0.0.1")
	if !errors.Is(err, errCommandTimedOut) || err.Error() != "ping.exe timed out after 0.3 s" {
		t.Fatalf("err = %v, want exactly %q", err, "ping.exe timed out after 0.3 s")
	}
	if took := time.Since(start); took > 4*time.Second {
		t.Fatalf("the command ran %v: it was not stopped at the limit", took)
	}
}

// The run's own deadline is not this command's limit: it is never named as the command timing out.
func TestRunCommandRunDeadlineIsNotATimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, err := runCommand(ctx, pingExe(t), "-n", "30", "127.0.0.1")
	if err == nil || errors.Is(err, errCommandTimedOut) || err.Error() != "ping.exe exited with code 1" {
		t.Fatalf("err = %v: the run's deadline must not read as the command's own timeout", err)
	}
}

func TestLimitedBufferCaps(t *testing.T) {
	b := &limitedBuffer{max: 4}
	n, _ := b.Write([]byte("abcdef"))
	if n != 6 || b.buf.String() != "abcd" || !b.over {
		t.Fatalf("n=%d buf=%q over=%v", n, b.buf.String(), b.over)
	}
}
