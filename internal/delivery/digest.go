package delivery

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/state"
	"github.com/patchseer/patchseer/internal/textsafe"
)

// digestHour: the digest is written by the first completed run at or after 07:00 local on a day
// that has none yet (spec §3.2, Question 65).
const digestHour = 7

// DigestName is the day's file name in the digest folder: YYYY-MM-DD.md.
func DigestName(date string) string { return date + ".md" }

// DigestDue says which local day now is in, whether that day's file is already there (whatever the
// hour: Question 66), and whether its digest is due: at or after 07:00 local, not the last digest's
// day, and no file of that name. A nil loc is the local zone.
func DigestDue(now time.Time, loc *time.Location, lastDate string, exists func(name string) bool) (date string, due, already bool) {
	if loc == nil {
		loc = time.Local
	}
	local := now.In(loc)
	date = local.Format(time.DateOnly)
	already = exists(DigestName(date))
	due = local.Hour() >= digestHour && date != lastDate && !already
	return date, due, already
}

// SourceNote is one source in the digest: Name from the list; State and Detail from health.json, a
// state file any program running as the user can write, so they are untrusted text (hard rule 6).
type SourceNote struct{ Name, State, Detail string }

// DigestSources counts the sources fetched on this PC this run and those examined (spec §5.5).
type DigestSources struct {
	Fetched, Examined, HeadlineOutlets, HeadlineOutletsExamined int
	Failing, Gaps                                               []SourceNote
}

// DigestCoverage is the coverage notes' counts and lines (spec §6.4 tier 8).
type DigestCoverage struct {
	OSVNotChecked, OSVNotSentPrivate, ResolvedSince, PendingDropped int
	SetAside                                                        int // findings the user set aside (spec §7.4)
	NeedsMappingKeys, Notes                                         []string
}

// Digest is everything one day's digest says. CoversFrom zero means the first digest.
type Digest struct {
	Date                 string
	Now, CoversFrom      time.Time
	Loc                  *time.Location
	Outcome              string
	FailedBecause        []string
	StoreOK              bool
	Sources              DigestSources
	Items, NeedsMapping  int
	NotFullyChecked      []string
	Open, Acked          []*findings.Record
	AffectsYou, Possibly []*findings.Record
	Mentions, Notices    []PendingItem
	Talks                []Talk
	Stories              []Story
	Coverage             DigestCoverage
}

var fixedCode = regexp.MustCompile(`^[a-z_]{1,40}$`)

// code writes a fixed code in backticks; anything else is untrusted text and escaped.
func code(s string) string {
	if fixedCode.MatchString(s) {
		return "`" + s + "`"
	}
	m, _ := textsafe.Markdown(s)
	return m
}

func codes(list []string) string {
	out := make([]string, len(list))
	for i, s := range list {
		out[i] = code(s)
	}
	return strings.Join(out, ", ")
}

// md is textsafe.Markdown, with " (hidden text removed)" when it took something out or the item
// already said it had (spec §7.2: an item that had hidden text says so).
func md(s string, hadHidden bool) string {
	m, hidden := textsafe.Markdown(s)
	if hidden || hadHidden {
		m += " (hidden text removed)"
	}
	return m
}

func esc(s string) string { m, _ := textsafe.Markdown(s); return m }

func linkSuffix(raw ...string) string {
	if l := safeLinks(raw); len(l) > 0 {
		return " " + strings.Join(l, " ")
	}
	return ""
}

// DigestMarkdown is the day's digest (spec §7.1): the top line of what was examined, then the
// sections in §6.4's order, each always present and saying so when empty. Every variable string
// passes textsafe.Markdown and every link textsafe.Link; fixed codes are in backticks; no images;
// summaries are never written (titles and links only).
func DigestMarkdown(d Digest) []byte {
	loc := d.Loc
	if loc == nil {
		loc = time.Local
	}
	stamp := func(t time.Time) string { return t.In(loc).Format("2006-01-02 15:04") }
	day := func(it PendingItem) string {
		if !it.Dated {
			return "undated"
		}
		return it.Published.In(loc).Format(time.DateOnly)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# Security digest %s\n\n", esc(d.Date))
	fmt.Fprintf(&b, "Checked %d of %d sources against %d things you have (%d need mapping). %d urgent open, %d affect you, %d possibly, %d mentions.\n",
		d.Sources.Examined, d.Sources.Fetched, d.Items, d.NeedsMapping, len(d.Open), len(d.AffectsYou), len(d.Possibly), len(d.Mentions))
	if len(d.NotFullyChecked) > 0 {
		fmt.Fprintf(&b, "\nNot fully checked: %s.\n", codes(d.NotFullyChecked))
	}
	if d.Outcome == "failed" {
		causes := d.FailedBecause
		if len(causes) == 0 {
			causes = []string{"unknown"}
		}
		fmt.Fprintf(&b, "\nFAILED: %s. See status.json.\n", codes(causes))
	}
	if d.CoversFrom.IsZero() {
		fmt.Fprintf(&b, "\nFirst digest: covers everything found so far, to %s (local time).\n", stamp(d.Now))
	} else {
		fmt.Fprintf(&b, "\nCovers %s to %s (local time).\n", stamp(d.CoversFrom), stamp(d.Now))
	}
	if len(d.Sources.Gaps) > 0 {
		b.WriteString("\n")
		for _, g := range d.Sources.Gaps {
			fmt.Fprintf(&b, "May have missed news: %s: %s\n", esc(g.Name), esc(g.Detail))
		}
	}

	b.WriteString("\n## Urgent (open)\n")
	switch {
	case !d.StoreOK:
		b.WriteString("\nThe list of urgent items could not be read this run.\n")
	case len(d.Open) == 0:
		b.WriteString("\nNone open.\n")
	}
	if d.StoreOK {
		for i, r := range d.Open {
			writeRecord(&b, 3, i+1, r, d.Now, loc, true)
		}
		writeAcked(&b, 3, d.Acked, loc)
	}

	for _, tier := range []struct {
		title string
		list  []*findings.Record
	}{{"Affects you", d.AffectsYou}, {"Possibly affects you", d.Possibly}} {
		fmt.Fprintf(&b, "\n## %s (new since the last digest)\n", tier.title)
		if len(tier.list) == 0 {
			b.WriteString("\nNone new.\n")
		}
		for i, r := range tier.list {
			writeRecord(&b, 3, i+1, r, d.Now, loc, false)
		}
	}

	b.WriteString("\n## Mentioned\n\n")
	if len(d.Mentions) == 0 {
		b.WriteString("None.\n")
	}
	for _, it := range d.Mentions {
		keys := make([]string, len(it.Mentions))
		for i, k := range it.Mentions {
			keys[i] = esc(k)
		}
		fmt.Fprintf(&b, "- %s (%s, %s) mentions %s%s\n", md(itemTitle(it), it.HiddenText), esc(it.Outlet), day(it), strings.Join(keys, ", "), linkSuffix(it.Link))
	}

	b.WriteString("\n## Notices\n\n")
	if len(d.Notices) == 0 {
		b.WriteString("None new.\n")
	}
	for _, it := range d.Notices {
		fmt.Fprintf(&b, "- %s: %s (%s)%s\n", esc(it.SourceName), md(itemTitle(it), it.HiddenText), day(it), linkSuffix(it.Link))
	}

	b.WriteString("\n## New talks\n\n")
	if len(d.Talks) == 0 {
		b.WriteString("None new.\n")
	}
	for _, t := range d.Talks {
		fmt.Fprintf(&b, "- %s (%s, %d file(s))%s\n", md(t.Title, false), esc(t.Source), t.Files, linkSuffix(t.Link))
	}

	b.WriteString("\n## Top 5 headlines\n\n")
	switch {
	case d.Sources.HeadlineOutletsExamined == 0:
		b.WriteString("No headline source was read since the last digest.\n")
	default:
		if d.Sources.HeadlineOutletsExamined < d.Sources.HeadlineOutlets {
			fmt.Fprintf(&b, "Ranked from %d of %d headline outlets.\n\n", d.Sources.HeadlineOutletsExamined, d.Sources.HeadlineOutlets)
		}
		if len(d.Stories) == 0 {
			b.WriteString("None.\n")
		}
		for i, s := range d.Stories {
			outlets := make([]string, len(s.Outlets))
			for j, o := range s.Outlets {
				outlets[j] = esc(o)
			}
			cves := ""
			if len(s.CVEs) > 0 {
				cves = " " + esc(strings.Join(s.CVEs, " "))
			}
			fmt.Fprintf(&b, "%d. %s (%d outlet(s): %s)%s%s\n", i+1, md(s.Title, false), len(s.Outlets), strings.Join(outlets, ", "), linkSuffix(s.Links...), cves)
		}
	}

	b.WriteString("\n## Coverage notes\n\n")
	notes := coverageLines(d)
	if len(notes) == 0 {
		b.WriteString("None.\n")
	}
	for _, l := range notes {
		b.WriteString(l + "\n")
	}
	return []byte(b.String())
}

func coverageLines(d Digest) []string {
	c := d.Coverage
	var out []string
	if n := len(c.NeedsMappingKeys); n > 0 {
		keys := make([]string, n)
		for i, k := range c.NeedsMappingKeys {
			keys[i] = esc(k)
		}
		out = append(out, fmt.Sprintf("- %d program(s) need mapping: %s; run patchseer translations draft for suggested entries", n, strings.Join(keys, ", ")))
	}
	if c.OSVNotChecked > 0 {
		out = append(out, fmt.Sprintf("- OSV: %d package(s) NOT CHECKED", c.OSVNotChecked))
	}
	if c.OSVNotSentPrivate > 0 {
		out = append(out, fmt.Sprintf("- OSV: %d not sent (private)", c.OSVNotSentPrivate))
	}
	if c.SetAside > 0 {
		out = append(out, fmt.Sprintf("- %d finding(s) set aside: see the report page", c.SetAside))
	}
	if len(d.Sources.Failing) > 0 {
		out = append(out, "- Failing sources:")
		for _, s := range d.Sources.Failing {
			out = append(out, fmt.Sprintf("  - %s (%s): %s", esc(s.Name), code(s.State), esc(s.Detail)))
		}
	}
	if c.ResolvedSince > 0 {
		out = append(out, fmt.Sprintf("- %d urgent item(s) resolved since the last digest", c.ResolvedSince))
	}
	if c.PendingDropped > 0 {
		out = append(out, fmt.Sprintf("- %d older item(s) were dropped from the pending list (kept 30 days, at most 5,000)", c.PendingDropped))
	}
	for _, n := range c.Notes {
		out = append(out, "- "+esc(n))
	}
	return out
}

// ErrDigestExists: a file (or anything) of the day's digest name is already in the folder. It is
// never overwritten (Question 66).
var ErrDigestExists = errors.New("digest: a file of that name exists")

// WriteDigest writes the day's digest into the digest folder (created 0o700), atomically, unless
// anything of that name is already there.
func WriteDigest(dir, name string, b []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(dir, name)
	if _, err := os.Lstat(path); err == nil {
		return ErrDigestExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return state.WriteFile(path, b)
}
