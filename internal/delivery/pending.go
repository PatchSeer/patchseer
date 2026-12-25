package delivery

import (
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/patchseer/patchseer/internal/sources"
	"github.com/patchseer/patchseer/internal/translate"
)

// PendingItem is one new item of a mention, headline, notice or talks source, waiting for the next
// digest (spec §3.4). Summaries are matched for mentions, never stored.
type PendingItem struct {
	Source     string    `json:"source"`      // the source ID
	SourceName string    `json:"source_name"` // its Name in the list: what the digest shows
	Outlet     string    `json:"outlet"`
	Role       string    `json:"role"`
	ID         string    `json:"id"`
	Title      string    `json:"title"`
	Link       string    `json:"link"` // the item's link, else the source URL (a folder listing has none)
	Published  time.Time `json:"published"`
	Dated      bool      `json:"dated"`
	HiddenText bool      `json:"hidden_text"`
	FirstSeen  time.Time `json:"first_seen"`
	Mentions   []string  `json:"mentions,omitempty"`
}

// Pending is state\pending.json: what the runs found since the last digest. Seen maps
// "source|id" to the last run that saw the item, for every item ever added, and survives the clear
// after a digest: undated sources hand every item to every run (sources' advanceCursor), and dated
// ones repeat items inside the cursor's overlap, so without it a listed item would come back.
type Pending struct {
	Items    []PendingItem        `json:"items"`
	Seen     map[string]time.Time `json:"seen"`
	Dropped  int                  `json:"dropped"`  // trimmed since the last digest
	Resolved int                  `json:"resolved"` // urgent items resolved since the last digest
	// Gaps are the "may have missed items" notes any run found since the last digest (final review
	// I1): the next successful fetch of a source clears its note, so the digest run may not see it.
	Gaps []PendingGap `json:"gaps,omitempty"`
}

// PendingGap is one source's gap note: Name from the list, Note fixed text with two dates.
type PendingGap struct {
	Source string `json:"source"`
	Name   string `json:"name"`
	Note   string `json:"note"`
}

var pendingRoles = map[string]bool{"mention": true, "headline": true, "notice": true, "talks": true}

// The bounds (Question 67): a laptop off for months cannot grow the file without limit. Seen lasts
// longer than any fetch_every_hours, and an item still on a page is seen again every run.
const pendingKeepDays, pendingMaxItems, seenKeepDays = 30, 5000, 60

// Add appends every new item of an examined pending-role source not seen before, with FirstSeen
// now; an item already seen has its time refreshed and is skipped. Mention, headline and talks
// items carry the watched entries their title and summary name; notices are shown, not matched.
func (p *Pending) Add(outs []sources.Outcome, entries []translate.Entry, now time.Time) (added int) {
	if p.Seen == nil {
		p.Seen = map[string]time.Time{}
	}
	for _, o := range outs {
		// A gap of any source whose items are used and not covered by another source (spec §3.2a).
		if o.Health.GapNote != "" && !o.Source.CountOnly && o.Source.GapFallback == "" {
			g := PendingGap{Source: o.Source.ID, Name: o.Source.Name, Note: o.Health.GapNote}
			if !slices.Contains(p.Gaps, g) {
				p.Gaps = append(p.Gaps, g)
			}
		}
		if !pendingRoles[o.Source.Role] || !o.Health.State.Examined() {
			continue
		}
		for _, it := range o.New {
			key := o.Source.ID + "|" + it.ID
			_, seen := p.Seen[key]
			p.Seen[key] = now
			if seen {
				continue
			}
			pi := PendingItem{
				Source: o.Source.ID, SourceName: o.Source.Name, Outlet: o.Source.Outlet, Role: o.Source.Role,
				ID: it.ID, Title: it.Title, Link: it.Link, Published: it.Published, Dated: it.Dated,
				HiddenText: it.HiddenText, FirstSeen: now,
			}
			if pi.Link == "" {
				pi.Link = o.Source.URL
			}
			if o.Source.Role != "notice" {
				pi.Mentions = Mentions(entries, it.Title+" "+it.Summary)
			}
			p.Items = append(p.Items, pi)
			added++
		}
	}
	return added
}

// Trim drops items first seen more than 30 days ago, then the oldest while more than 5,000 remain
// (Items is in FirstSeen order: Add appends), and counts them in Dropped. Seen entries not seen for
// 60 days are forgotten, uncounted: they are memory, not news.
func (p *Pending) Trim(now time.Time) (dropped int) {
	cutoff := now.AddDate(0, 0, -pendingKeepDays)
	kept := p.Items[:0]
	for _, it := range p.Items {
		if it.FirstSeen.Before(cutoff) {
			dropped++
			continue
		}
		kept = append(kept, it)
	}
	p.Items = kept
	if over := len(p.Items) - pendingMaxItems; over > 0 {
		p.Items = append([]PendingItem(nil), p.Items[over:]...)
		dropped += over
	}
	p.Dropped += dropped
	seenCutoff := now.AddDate(0, 0, -seenKeepDays)
	for k, at := range p.Seen {
		if at.Before(seenCutoff) {
			delete(p.Seen, k)
		}
	}
	return dropped
}

// itemTitle is how an item is shown: its title, else its ID percent-decoded (the raw ID when that
// fails) without a trailing "/": a folder listing's items have names, not titles.
func itemTitle(it PendingItem) string {
	if it.Title != "" {
		return it.Title
	}
	s, err := url.PathUnescape(it.ID)
	if err != nil {
		s = it.ID
	}
	return strings.TrimSuffix(s, "/")
}
