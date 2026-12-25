package main

import (
	"bufio"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/patchseer/patchseer/internal/delivery"
	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/paths"
	"github.com/patchseer/patchseer/internal/runner"
	"github.com/patchseer/patchseer/internal/state"
	"github.com/patchseer/patchseer/internal/textsafe"
)

var ackID = regexp.MustCompile(`^[0-9a-f]{8}$`)

const noOpenUrgent = "no open urgent item has ID "

// cmdAck acknowledges one open urgent item (spec §7.4): only in a console window, only after the
// user reads it and types "yes", and only while no scan holds the run lock. The question waits
// without the lock, so a forgotten window never stops a scan; an item that changed while it waited
// is refused. The acknowledgement is recorded with its date and what it covered, and stays listed while
// it holds (findings.endAck says when it ends).
func cmdAck(args []string, stdin io.Reader, stdout, stderr io.Writer, interactive func() bool, p paths.Paths, now func() time.Time) int {
	if len(args) != 1 || !ackID.MatchString(args[0]) {
		fmt.Fprintln(stderr, "ack needs the item's ID: patchseer ack <ID>")
		return 3
	}
	id := args[0]
	if !interactive() {
		fmt.Fprintln(stderr, "ack must be typed in a console window: it asks you to type yes")
		return 3
	}
	s, release, ok := lockedStore(p, "ack", stderr)
	if !ok {
		return 3
	}
	release()
	item := openUrgent(s, id, now())
	if item == nil {
		fmt.Fprintln(stderr, noOpenUrgent+id)
		return 3
	}
	asked := urgentText(item)
	shown := findings.Shown([]*findings.Record{item})
	fmt.Fprint(stdout, asked+"Type yes to acknowledge it: ")
	line, _ := bufio.NewReader(io.LimitReader(stdin, 64)).ReadString('\n')
	if strings.TrimRight(line, "\r\n") != "yes" {
		fmt.Fprintln(stdout, "not acknowledged")
		return 0
	}
	if s, release, ok = lockedStore(p, "ack", stderr); !ok {
		return 3
	}
	defer release()
	t := now()
	if item = openUrgent(s, id, t); item == nil {
		fmt.Fprintln(stderr, noOpenUrgent+id)
		return 3
	}
	if urgentText(item) != asked || findings.Shown([]*findings.Record{item}) != shown {
		fmt.Fprintln(stderr, "not acknowledged: this item changed while the question waited. Run the command again to see it.")
		return 3
	}
	if _, err := s.Ack(id, t); err != nil {
		fmt.Fprintln(stderr, noOpenUrgent+id)
		return 3
	}
	if err := state.WriteJSON(filepath.Join(p.State, "findings.json"), s); err != nil {
		fmt.Fprintln(stderr, "findings.json could not be written:", err)
		return 3
	}
	var d runner.DeliveryState
	state.ReadJSON(filepath.Join(p.State, "delivery.json"), &d) // unreadable: "last checked never"
	open, acked := s.Open(t)
	if err := delivery.WriteUrgent(p.Digest, delivery.UrgentMarkdown(t, open, acked, d.LastMatched, true, time.Local)); err != nil {
		fmt.Fprintln(stderr, "URGENT.md could not be written:", err)
		return 3
	}
	if !item.Acknowledged(t) { // its tier dropped while it was open
		fmt.Fprintln(stdout, "acknowledged. It is no longer urgent: the report page lists it under Fix soon or Watching.")
		return 0
	}
	fmt.Fprintln(stdout, "acknowledged. It comes back if it gets worse, if a fix is named or changes, or after 90 days.")
	return 0
}

// openUrgent is the open urgent item with this ID; nil when there is none.
func openUrgent(s findings.Store, id string, now time.Time) *findings.Record {
	for _, r := range s {
		if r.OpenUrgent(now) && r.Urgent.ID == id {
			return r
		}
	}
	return nil
}

// urgentText is what the user reads before typing yes.
func urgentText(r *findings.Record) string {
	what, _ := textsafe.Clean(r.What)
	about, _ := textsafe.Clean(strings.TrimSpace(r.Product + " " + r.Installed))
	do, _ := textsafe.Clean(r.Do)
	return fmt.Sprintf("%s\n  About: %s\n  What to do: %s\n", what, about, do)
}
