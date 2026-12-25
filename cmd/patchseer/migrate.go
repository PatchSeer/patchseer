package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/patchseer/patchseer/internal/legacy"
	"github.com/patchseer/patchseer/internal/lock"
	"github.com/patchseer/patchseer/internal/settings"
)

// cmdMigrate moves the install from before the rename (%LOCALAPPDATA%\<legacy.Folder>) to
// %LOCALAPPDATA%\PatchSeer, once, when a person types it (sharing design §3.8, §3.10). Every check
// comes first and refuses with nothing changed: a console, the folders' state, the old scheduled
// task gone, the old settings valid, no scan holding the old run lock, and a typed "yes". Then
// one rename moves everything; a rename that fails (a scan that started meanwhile holds a file
// open) changes nothing.
func cmdMigrate(stdin io.Reader, stdout, stderr io.Writer, interactive func() bool, localAppData string, taskExists func(name string) (bool, error), rename func(old, new string) error) int {
	if !interactive() {
		fmt.Fprintln(stderr, "migrate must be typed in a console window: it asks you to type yes")
		return 2
	}
	if localAppData == "" || !filepath.IsAbs(localAppData) {
		fmt.Fprintln(stderr, "could not migrate: LOCALAPPDATA is not an absolute path")
		return 1
	}
	oldRoot := filepath.Join(localAppData, legacy.Folder)
	newRoot := filepath.Join(localAppData, legacy.NewFolder)
	oldShown := `%LOCALAPPDATA%\` + legacy.Folder
	newShown := `%LOCALAPPDATA%\` + legacy.NewFolder

	st, err := legacy.Check(localAppData)
	if err != nil {
		fmt.Fprintln(stderr, "could not migrate:", err)
		return 1
	}
	switch st {
	case legacy.NothingToMove:
		fmt.Fprintf(stdout, "nothing to move: there is no %s\n", oldShown)
		return 0
	case legacy.AlreadyMoved:
		fmt.Fprintf(stdout, "already moved: %s exists and %s does not\n", newShown, oldShown)
		return 0
	case legacy.BothExist:
		fmt.Fprintf(stderr, "both %s and %s exist, so nothing was moved. If %s holds only bin\\patchseer.exe (a build made before the move), delete that folder by hand and run patchseer migrate again; otherwise look at both and keep one by hand\n", oldShown, newShown, newShown)
		return 1
	}

	registered, err := taskExists(legacy.TaskName)
	if err != nil {
		fmt.Fprintf(stderr, "could not tell whether the old scheduled task %s is still registered (%v), so nothing was changed\n", legacy.TaskName, err)
		return 1
	}
	if registered {
		fmt.Fprintf(stderr, "the old scheduled task is still registered, so nothing was changed. Remove it first, in PowerShell:\n  Unregister-ScheduledTask -TaskName %s -Confirm:$false\n", legacy.TaskName)
		return 1
	}

	if _, _, err := settings.LoadOld(filepath.Join(oldRoot, "config", "settings.json")); err != nil {
		fmt.Fprintf(stderr, "the old settings.json %v, so nothing was changed: fix it first\n", err)
		return 1
	}

	if code := lockFree(oldRoot, stderr); code != 0 {
		return code
	}
	fmt.Fprintf(stdout, "Move %s to %s? Type yes: ", oldShown, newShown)
	line, _ := bufio.NewReader(io.LimitReader(stdin, 64)).ReadString('\n')
	if strings.TrimRight(line, "\r\n") != "yes" {
		fmt.Fprintln(stdout, "not moved; nothing was changed")
		return 1
	}
	// Again just before the rename: the question may have waited a long time.
	if code := lockFree(oldRoot, stderr); code != 0 {
		return code
	}

	moved, err := legacy.Move(localAppData, rename)
	if err != nil {
		if _, statErr := os.Lstat(newRoot); errors.Is(statErr, fs.ErrNotExist) {
			fmt.Fprintf(stderr, "%v; nothing was changed\n", err)
		} else {
			fmt.Fprintf(stderr, "%v. Look at %s by hand\n", err, newShown)
		}
		return 1
	}
	fmt.Fprintf(stdout, "moved to %s\n", newShown)
	if moved.SettingsRewritten {
		fmt.Fprintf(stdout, "settings.json now has the new schema; the original is config\\%s\n", legacy.SettingsBackup)
	}
	if moved.OldExeRemoved {
		fmt.Fprintf(stdout, "removed the old program file bin\\%s\n", legacy.ExeName)
	}
	fmt.Fprint(stdout, `Next, in PowerShell, from the repo folder:
  1. go build -o "$env:LOCALAPPDATA\PatchSeer\bin\patchseer.exe" ./cmd/patchseer
  2. & "$env:LOCALAPPDATA\PatchSeer\bin\patchseer.exe" run
  3. & "$env:LOCALAPPDATA\PatchSeer\bin\patchseer.exe" schedule   (prints the task; changes nothing)
  4. $x = [xml]((& "$env:LOCALAPPDATA\PatchSeer\bin\patchseer.exe" schedule) -join "`+"`"+`n"); Register-ScheduledTask -TaskName PatchSeer -Xml $x.OuterXml -Force | Out-Null
`)
	return 0
}

// lockFree takes and releases the old run lock: a scan holding it is refused. Only when the old
// state folder exists (no state folder, no scan).
func lockFree(oldRoot string, stderr io.Writer) int {
	state := filepath.Join(oldRoot, "state")
	if _, err := os.Lstat(state); errors.Is(err, fs.ErrNotExist) {
		return 0
	} else if err != nil {
		fmt.Fprintln(stderr, "could not check the run lock, so nothing was changed:", err)
		return 1
	}
	l, err := lock.Acquire(filepath.Join(state, "run.lock"), fmt.Sprintf("migrate, pid %d", os.Getpid()))
	if errors.Is(err, lock.ErrHeld) {
		fmt.Fprintln(stderr, "a scan is running; try again when it has finished. Nothing was changed")
		return 1
	}
	if err != nil {
		fmt.Fprintln(stderr, "could not check the run lock, so nothing was changed:", err)
		return 1
	}
	if err := l.Release(); err != nil {
		fmt.Fprintln(stderr, "could not release the run lock:", err)
		return 1
	}
	return 0
}
