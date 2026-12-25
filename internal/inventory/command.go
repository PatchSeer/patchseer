package inventory

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"time"
)

const maxCommandOutput = 16 << 20

// commandTimeout is a variable only so a test can shorten it.
var commandTimeout = 60 * time.Second

// errCommandTimedOut marks a command that commandTimeout stopped (not the run's own deadline), so a
// reader can name the cause and decide whether to try again.
var errCommandTimedOut = errors.New("timed out")

// commandRunner is injectable so readers can be tested without the real programs.
type commandRunner func(ctx context.Context, exe string, args ...string) ([]byte, error)

// runCommand runs exe (an ABSOLUTE path: no PATH lookup, no shell) with input closed, a 60 s
// timeout and capped output (spec §4.4).
func runCommand(parent context.Context, exe string, args ...string) ([]byte, error) {
	if !filepath.IsAbs(exe) {
		return nil, fmt.Errorf("refusing to run %q: not an absolute path", exe)
	}
	ctx, cancel := context.WithTimeout(parent, commandTimeout)
	defer cancel()
	// Audited 2026-10-20: every caller passes a fixed program under %SystemRoot%,
	// %LOCALAPPDATA%\Microsoft\WindowsApps or %USERPROFILE%\.local\bin (claude.exe --version) with
	// fixed arguments; no fetched or inventory text reaches exe or args. Re-audit if a caller ever
	// builds either from data.
	cmd := exec.CommandContext(ctx, exe, args...) // nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
	// Input and stderr are the null device: stderr can name installed packages, and a
	// command's error reaches status.json and /doctor.
	cmd.Stdin, cmd.Stderr = nil, nil
	cmd.WaitDelay = 5 * time.Second
	out := &limitedBuffer{max: maxCommandOutput}
	cmd.Stdout = out
	err := cmd.Run()
	name := filepath.Base(exe)
	if out.over {
		return nil, fmt.Errorf("%s: output exceeded %d bytes", name, maxCommandOutput)
	}
	if err != nil {
		// Stopped by this command's own limit, not the run's deadline: the kill leaves exit code 1,
		// which once read as winget failing by itself (2026-10-27), so name the cause instead.
		if ctx.Err() != nil && parent.Err() == nil {
			return out.buf.Bytes(), fmt.Errorf("%s %w after %g s", name, errCommandTimedOut, commandTimeout.Seconds())
		}
		// Only the exit code and the OS cause: run the command by hand to see what it printed.
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return out.buf.Bytes(), fmt.Errorf("%s exited with code %d", name, ee.ExitCode())
		}
		return out.buf.Bytes(), fmt.Errorf("%s could not run: %v", name, osCause(err)) // fork/exec: an *fs.PathError
	}
	return out.buf.Bytes(), nil
}

// RunCommand is runCommand for other packages (the runner wires readers with it).
var RunCommand commandRunner = runCommand

type limitedBuffer struct {
	buf  bytes.Buffer
	max  int
	over bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := l.max - l.buf.Len(); len(p) > room {
		l.over = true
		if room > 0 {
			l.buf.Write(p[:room])
		}
		return len(p), nil
	}
	return l.buf.Write(p)
}
