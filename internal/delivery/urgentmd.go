// Package delivery tells the user about urgent items: URGENT.md in the digest folder, rewritten by
// every run (spec §7.4), and the phone push (spec §7.5).
package delivery

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/paths"
	"github.com/patchseer/patchseer/internal/state"
	"github.com/patchseer/patchseer/internal/textsafe"
)

const urgentHeader = "# Urgent security items\n\n"

var reasonText = map[string]string{
	findings.ReasonExploitedAffected: "Actively exploited, and your version is affected",
	findings.ReasonExploitedUnknown:  "Actively exploited; your version could not be compared: check it",
	findings.ReasonMalicious:         "Flagged as malicious",
	// The digest lists the other tiers too (milestone 4).
	findings.ReasonAffected:               "Your version is affected",
	findings.ReasonNotComparable:          "Your version could not be compared: check it",
	findings.ReasonSingleVersions:         "The advisory lists single versions only: it could not be told whether yours is affected",
	findings.ReasonVersionUnknown:         "The product is installed; its version is unknown",
	findings.ReasonRemovedFromStore:       "Removed from the store",
	findings.ReasonRemovedFromMarketplace: "Removed from the Marketplace",
	findings.ReasonProductNotice:          "A notice in the product's own security feed",
}

// UrgentMarkdown is URGENT.md as of now: every open urgent item, then the acknowledged ones.
// Every field passes textsafe.Markdown and every link textsafe.Link (spec §7.2); no images. A
// store that could not be read this run is said so, never shown as "nothing open".
func UrgentMarkdown(now time.Time, open, acked []*findings.Record, lastChecked time.Time, storeOK bool, loc *time.Location) []byte {
	if loc == nil {
		loc = time.Local
	}
	checked := "never"
	if !lastChecked.IsZero() {
		checked = lastChecked.In(loc).Format("2006-01-02 15:04")
	}
	var b strings.Builder
	b.WriteString(urgentHeader)
	if !storeOK {
		fmt.Fprintf(&b, "The list of urgent items could not be read this run (last checked %s). Run patchseer again; if this stays, check the scanner status.\n", checked)
		return []byte(b.String())
	}
	if len(open) == 0 && lastChecked.IsZero() {
		b.WriteString("Not checked yet: no scan has finished its checks. This is not an all-clear.\n")
	} else if len(open) == 0 {
		fmt.Fprintf(&b, "No open urgent items (last checked %s).\n", checked)
	} else {
		fmt.Fprintf(&b, "%d open (last checked %s). Each stays here until it is fixed or you acknowledge it with `%s ack <ID>` in a console.\n", len(open), checked, paths.ExeCommand)
	}
	for i, r := range open {
		writeRecord(&b, 2, i+1, r, now, loc, true)
	}
	writeAcked(&b, 2, acked, loc)
	return []byte(b.String())
}

// writeRecord writes one finding as a numbered item under a heading of depth level (2 in URGENT.md,
// 3 in the digest, where items sit inside "##" sections): what, the urgent ID, what it is about, why,
// what to do, when it was opened (urgent) and why it is back, or when it was first seen, its EPSS
// score and its links.
func writeRecord(b *strings.Builder, level, n int, r *findings.Record, now time.Time, loc *time.Location, urgent bool) {
	what, _ := textsafe.Markdown(r.What)
	about, _ := textsafe.Markdown(strings.TrimSpace(r.Product + " " + r.Installed))
	do, _ := textsafe.Markdown(r.Do)
	why := reasonText[r.Reason]
	if why == "" {
		why, _ = textsafe.Markdown(r.Reason)
	}
	fmt.Fprintf(b, "\n%s %d. %s\n\n", strings.Repeat("#", level), n, what)
	if urgent {
		id, _ := textsafe.Markdown(r.Urgent.ID)
		fmt.Fprintf(b, "- **ID:** %s\n- **About:** %s\n- **Why urgent:** %s\n- **What to do:** %s\n- **Opened:** %s\n",
			id, about, why, do, r.Urgent.OpenedAt.In(loc).Format("2006-01-02 15:04"))
		if note := r.BackNote(now, loc); note != "" {
			fmt.Fprintf(b, "- **Back:** %s\n", note) // fixed words and a date
		}
	} else {
		fmt.Fprintf(b, "- **About:** %s\n- **Why:** %s\n- **What to do:** %s\n- **First seen:** %s\n",
			about, why, do, r.FirstSeen.In(loc).Format("2006-01-02 15:04"))
	}
	if r.EPSS != nil {
		fmt.Fprintf(b, "- **EPSS:** %.3f\n", *r.EPSS) // the list's order within the tier (spec §6.4)
	}
	if links := safeLinks(r.Links); len(links) > 0 {
		fmt.Fprintf(b, "- **Links:** %s\n", strings.Join(links, " "))
	}
}

// writeAcked lists the acknowledged urgent items (spec §7.4), when there are any.
func writeAcked(b *strings.Builder, level int, acked []*findings.Record, loc *time.Location) {
	if len(acked) == 0 {
		return
	}
	fmt.Fprintf(b, "\n%s Acknowledged (listed until they come back or are fixed)\n\n", strings.Repeat("#", level))
	for _, r := range acked {
		what, _ := textsafe.Markdown(r.What)
		id, _ := textsafe.Markdown(r.Urgent.ID)
		fmt.Fprintf(b, "- %s (ID %s), acknowledged %s\n", what, id, r.Urgent.AckedAt.In(loc).Format("2006-01-02"))
	}
}

// safeLinks is every link textsafe.Link accepts, as "<URL>"; the others are left out.
func safeLinks(raw []string) []string {
	var links []string
	for _, l := range raw {
		if ok, good := textsafe.Link(l); good {
			links = append(links, ok)
		}
	}
	return links
}

// WriteUrgent writes URGENT.md into the digest folder (created 0o700), atomically, never over a file
// that is not PatchSeer's (ErrNotOurs).
func WriteUrgent(dir string, b []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(dir, "URGENT.md")
	if err := MayReplace(path); err != nil {
		return err
	}
	return state.WriteFile(path, b)
}
