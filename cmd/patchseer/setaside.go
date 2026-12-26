package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/lock"
	"github.com/patchseer/patchseer/internal/paths"
	"github.com/patchseer/patchseer/internal/state"
	"github.com/patchseer/patchseer/internal/textsafe"
)

const changedSince = "nothing was set aside: something about these changed. Refresh the report page and copy the command again."

const maxWhy = 200 // characters of the reason kept

// cmdSetAside sets checked findings aside (spec §7.4, amended by the set-aside plan): only in a
// console window, only after the user sees them and types "yes", and only while no scan holds the
// run lock. All of the IDs or none. seen is the code (findings.Shown) of what the page showed, or
// "" for a command typed by hand: anything changed since is refused, and so is anything that
// changes while the question waits. It waits without the lock, so a forgotten window never stops a
// scan. It then rewrites the report page.
func cmdSetAside(ids []string, seen string, stdin io.Reader, stdout, stderr io.Writer, interactive func() bool, p paths.Paths, now func() time.Time) int {
	ids, ok := asideIDs("set-aside", ids, stderr)
	if !ok {
		return 3
	}
	if !interactive() {
		fmt.Fprintln(stderr, "set-aside must be typed in a console window: it asks you to type yes")
		return 3
	}
	s, release, ok := lockedStore(p, "set-aside", stderr)
	if !ok {
		return 3
	}
	release()
	// Before the question is asked, so that a list that would be refused is not asked about. This
	// store is never written.
	recs, err := s.SetAside(ids, "", now())
	if err != nil {
		fmt.Fprintf(stderr, "nothing was set aside: %v. If a scan has run since, refresh the report page and copy the command again.\n", err)
		return 3
	}
	shown := findings.Shown(recs)
	if seen != "" && seen != shown {
		fmt.Fprintln(stderr, changedSince)
		return 3
	}
	many := len(recs) > 1
	fmt.Fprintf(stdout, "%d %s:\n", len(recs), plural(many, "finding", "findings"))
	for _, r := range recs {
		name := r.Product
		if !strings.Contains(name, r.Installed) { // some products are named with their version
			name += " " + r.Installed
		}
		fmt.Fprintln(stdout, "  "+oneLine(name)+", "+oneLine(r.Advisory))
	}
	// A line longer than the limit is cut there, the answer after it is lost, and nothing is set aside.
	in := bufio.NewReader(io.LimitReader(stdin, 4096))
	fmt.Fprint(stdout, "Why? (optional, Enter to skip) ")
	typed, _ := in.ReadString('\n')
	fmt.Fprintf(stdout, "Type yes to set %s aside: ", plural(many, "it", "them"))
	if answer, _ := in.ReadString('\n'); strings.TrimRight(answer, "\r\n") != "yes" {
		fmt.Fprintln(stdout, "nothing was set aside")
		return 0
	}
	why := oneLine(typed)
	if r := []rune(why); len(r) > maxWhy {
		why = string(r[:maxWhy])
	}
	if s, release, ok = lockedStore(p, "set-aside", stderr); !ok {
		return 3
	}
	defer release()
	t := now()
	if recs, err = s.SetAside(ids, why, t); err != nil || findings.Shown(recs) != shown {
		fmt.Fprintln(stderr, changedSince)
		return 3
	}
	return saveAside(s, p, t, fmt.Sprintf("%d set aside", len(recs)), stdout, stderr)
}

// cmdBringBack ends set-asides. It asks nothing: it only shows more.
func cmdBringBack(ids []string, stdout, stderr io.Writer, p paths.Paths, now func() time.Time) int {
	ids, ok := asideIDs("bring-back", ids, stderr)
	if !ok {
		return 3
	}
	s, release, ok := lockedStore(p, "bring-back", stderr)
	if !ok {
		return 3
	}
	defer release()
	t := now()
	recs, err := s.BringBack(ids, t)
	if err != nil {
		fmt.Fprintf(stderr, "nothing was brought back: %v. If a scan has run since, refresh the report page and copy the command again.\n", err)
		return 3
	}
	return saveAside(s, p, t, fmt.Sprintf("%d brought back", len(recs)), stdout, stderr)
}

// oneLine is s cleaned, on one line.
func oneLine(s string) string {
	s, _ = textsafe.Clean(s)
	return strings.Join(strings.Fields(s), " ")
}

func plural(many bool, one, more string) string {
	if many {
		return more
	}
	return one
}

// asideIDs is the IDs without repeats, in order; ok is false (and stderr says why) for a list that
// is empty, too long, or holds anything but an ID.
func asideIDs(cmd string, args []string, stderr io.Writer) (ids []string, ok bool) {
	bad := false
	for _, a := range args {
		bad = bad || !ackID.MatchString(a)
		if !slices.Contains(ids, a) {
			ids = append(ids, a)
		}
	}
	if bad || len(ids) == 0 || len(ids) > findings.MaxSetAsideIDs {
		fmt.Fprintf(stderr, "%s needs 1 to %d IDs of 8 characters each: copy the command from the report page\n", cmd, findings.MaxSetAsideIDs)
		return nil, false
	}
	return ids, true
}

// saveAside writes the store, then the page that shows it. A page that could not be written does
// not undo the decision.
func saveAside(s findings.Store, p paths.Paths, t time.Time, done string, stdout, stderr io.Writer) int {
	if err := state.WriteJSON(filepath.Join(p.State, "findings.json"), s); err != nil {
		fmt.Fprintln(stderr, "findings.json could not be written:", err)
		return 3
	}
	if _, _, err := writePage(p, t, ""); err != nil {
		fmt.Fprintln(stdout, done+".")
		fmt.Fprintln(stderr, "the report page could not be written: the next scan will show it")
		return 3
	}
	fmt.Fprintln(stdout, done+". Refresh the report page.")
	return 0
}

// lockedStore takes the run lock for a command the user typed and reads findings.json; release
// gives the lock back. ok is false (and stderr says why) when either cannot be done.
func lockedStore(p paths.Paths, cmd string, stderr io.Writer) (s findings.Store, release func(), ok bool) {
	if err := os.MkdirAll(p.State, 0o700); err != nil {
		fmt.Fprintln(stderr, "could not run:", err)
		return nil, nil, false
	}
	lk, err := lock.Acquire(filepath.Join(p.State, "run.lock"), fmt.Sprintf("%s, pid %d", cmd, os.Getpid()))
	if errors.Is(err, lock.ErrHeld) {
		fmt.Fprintln(stderr, "a scan is running; try again in a few minutes")
		return nil, nil, false
	}
	if err != nil {
		fmt.Fprintln(stderr, "could not run:", err)
		return nil, nil, false
	}
	found, err := state.ReadJSON(filepath.Join(p.State, "findings.json"), &s)
	if err != nil || (found && s == nil) {
		lk.Release()
		fmt.Fprintln(stderr, "findings.json could not be read")
		return nil, nil, false
	}
	for k, r := range s {
		if r == nil {
			delete(s, k)
		}
	}
	return s, func() { lk.Release() }, true
}
