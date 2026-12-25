package report

import (
	"fmt"
	"strconv"
	"time"

	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/paths"
)

// The commands a card offers.
const (
	verbSetAside  = "set-aside"
	verbBringBack = "bring-back"
)

// withAside adds what the user decided to cards made from list, one for one: the command verb offers
// (none when verb is empty), when and why a finding was set aside, or why it is back.
func withAside(cs []card, list []*findings.Record, verb string, now time.Time, loc *time.Location) []card {
	for i, r := range list {
		c := &cs[i]
		if verb != "" {
			c.rec, c.AsideVerb = r, verb
			c.AsideCommand = asideCommand(verb, []*findings.Record{r})
		}
		sa := r.SetAside
		switch {
		case sa == nil:
		case r.IsSetAside(now):
			c.AsideNote = "Set aside " + day(sa.At, loc) + ", back by " + day(sa.At.Add(findings.SetAsideFor), loc) + "."
			why, hidden := oneLine(sa.Why)
			if why != "" {
				c.AsideNote += " Why: " + why
			}
			c.Hidden = c.Hidden || hidden
		default:
			c.Returned = returnedNote(sa, now, loc)
		}
	}
	return cs
}

// returnedNote says why a set-aside finding is back; nothing when it did not end and did not run
// out (a date in the future, which hides nothing).
func returnedNote(sa *findings.SetAside, now time.Time, loc *time.Location) string {
	code := sa.Ended
	if sa.EndedAt.IsZero() {
		if sa.At.After(now) || now.Before(sa.At.Add(findings.SetAsideFor)) {
			return ""
		}
		code = findings.EndedTime
	}
	return "You set this aside on " + day(sa.At, loc) + ". It is back because " + findings.EndedWords(code) + "."
}

func day(t time.Time, loc *time.Location) string { return t.In(loc).Format("2006-01-02") }

// asideCommand is one command for recs; none for a list the command would refuse. Setting aside
// carries the code of what this page shows, so an old page's command is refused once it changed.
func asideCommand(verb string, recs []*findings.Record) string {
	if verb == "" || len(recs) == 0 || len(recs) > findings.MaxSetAsideIDs {
		return ""
	}
	cmd := paths.ExeCommand + " " + verb
	if verb == verbSetAside {
		cmd += " --seen " + findings.Shown(recs)
	}
	for _, r := range recs {
		cmd += " " + findings.UrgentID(findings.Key(r.Advisory, r.Item)) // hex digits only, both
	}
	return cmd
}

// groupAside sets g's own command and notes from its members b: the members are folded away.
func groupAside(g *fixGroup, b []card) {
	var recs []*findings.Record
	returned, sameNote := 0, true
	for _, c := range b {
		if c.rec != nil {
			recs = append(recs, c.rec)
		}
		if c.Returned != "" {
			returned++
		}
		sameNote = sameNote && c.AsideNote == b[0].AsideNote
	}
	g.Card.AsideCommand = asideCommand(g.Card.AsideVerb, recs)
	g.Card.AsideNote, g.Card.Returned = "", ""
	if sameNote {
		g.Card.AsideNote = b[0].AsideNote
	}
	switch {
	case returned == 1:
		g.Card.Returned = "1 of these came back after you set it aside. The list below says why."
	case returned > 1:
		g.Card.Returned = strconv.Itoa(returned) + " of these came back after you set them aside. The list below says why."
	}
}

// asideNote heads the set-aside list: hidden is not unchecked. Its reasons are the ones endSetAside
// knows, and its days are SetAsideFor's.
var asideNote = fmt.Sprintf("Still checked on every scan. Each comes back by itself if a fix is named or changes, attackers start using it, "+
	"another version or copy is affected, or %d days pass.", int(findings.SetAsideFor.Hours()/24))

// withBack says on the cards made from list, one for one, which of them were acknowledged before and
// why they are back. It speaks over a set-aside that ended earlier.
func withBack(cs []card, list []*findings.Record, now time.Time, loc *time.Location) []card {
	for i, r := range list {
		if note := r.BackNote(now, loc); note != "" {
			cs[i].Returned = note
		}
	}
	return cs
}

// withAcked says on each acknowledged card how long that lasts.
func withAcked(cs []card, list []*findings.Record, loc *time.Location) []card {
	for i, r := range list {
		cs[i].AsideNote = "Acknowledged " + day(r.Urgent.AckedAt, loc) + ", back by " + day(r.Urgent.AckedAt.Add(findings.AckFor), loc) + "."
	}
	return cs
}

// ackedNote heads the acknowledged list, as asideNote does the other. Its reasons are the ones
// endAck knows.
var ackedNote = fmt.Sprintf("Still checked on every scan. Each comes back by itself if another copy is affected, it is confirmed to affect you, "+
	"a fix is named or changes, or %d days pass. A newer version alone does not bring it back while PatchSeer cannot compare it.", int(findings.AckFor.Hours()/24))

// asideLine is the count under the page's title: a page that hides something always says so.
func asideLine(n int) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprintf("%d set aside.", n)
}
