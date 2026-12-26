package report

import (
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/translate"
)

// stuckAfter is how long the same fix waits before its card says the command may not be working
// (decided 2026-12-23: 3 days, about 12 scans).
const stuckAfter = 3 * 24 * time.Hour

// lead is the line above a card's command: what to know before running it (spec §7.7, amended
// 2026-12-23). The text runs Bold, Text, Link, After.
type lead struct {
	Bold, Text, After string
	Link              *linkView
	since             time.Time // when the wait began; zero for a line that is not about waiting
}

// stuckFor is the line for a finding whose command has been offered for stuckAfter with the same
// installed version and the same fix; nil otherwise. PatchSeer cannot know whether the command was
// run, so the line says "if". Only commands that can find nothing while a fix exists get one: npm's
// own note already says what to do when an item stays, and pip and uv fetch the fix itself.
func stuckFor(r *findings.Record, steps []fixStep, urls map[string]string, now time.Time, loc *time.Location) *lead {
	if len(steps) == 0 || r.Fixed == "" || r.WaitingSince.IsZero() || now.Sub(r.WaitingSince) < stuckAfter {
		return nil
	}
	l := &lead{Bold: "Waiting since " + day(r.WaitingSince, loc) + ".", since: r.WaitingSince}
	cmd := steps[0].Command
	switch {
	case strings.HasPrefix(cmd, "winget upgrade "):
		if href, text, ok := safeLink(urls[wingetIDOf(cmd)], ""); ok {
			l.Text, l.After = "If the command below finds no upgrade, download the update from ", " instead."
			l.Link = &linkView{Href: href, Text: text}
		} else {
			l.Text = "If the command below finds no upgrade, update from inside the program or from its maker's website."
		}
	case strings.HasPrefix(cmd, "pymanager install --update "):
		l.Text = "If the command below says Python is already up to date, the fixed version may not be released yet."
		if r.Tier == findings.Urgent {
			l.Text += " Until it is, see the advisory for a workaround."
		} else {
			l.Text += " Nothing more to do for now."
		}
	default:
		return nil
	}
	return l
}

// wingetIDOf is the package ID, lower-case, in a command wingetUpgrade built.
func wingetIDOf(cmd string) string {
	id, _, _ := strings.Cut(strings.TrimPrefix(cmd, "winget upgrade --id "), " ")
	return strings.ToLower(id)
}

// UpdateURLs is the download page (update_url) of each winget package in the
// program list (translate.LoadMerged), by lower-case winget ID, so that a bundled component finds its host's.
// Only an https link with a host and no user name counts: any other is as if it were not there.
func UpdateURLs(configDir string) map[string]string {
	entries, _ := translate.LoadMerged(filepath.Join(configDir, "translations.json")) // a broken own list: the shared one
	urls := map[string]string{}
	for _, e := range entries {
		if e.WingetID == "" {
			continue
		}
		if _, _, ok := safeLink(e.UpdateURL, ""); !ok {
			continue
		}
		if u, err := url.Parse(e.UpdateURL); err == nil && u.Scheme == "https" {
			urls[strings.ToLower(e.WingetID)] = e.UpdateURL
		}
	}
	return urls
}

const noFixFound = "PatchSeer found no fixed version for yours in the advisory."

// noFixLead is the line for an affected item whose advisory names no fixed version for the one installed (it may
// name fixes for others). "None listed" is
// not "none exists": an advisory for "through 8.30.1" never names the release that fixes it, so a
// program keeps its command. An item attackers are using is never told there is nothing to do.
func noFixLead(r *findings.Record, steps []fixStep) *lead {
	urgent := r.Tier == findings.Urgent
	if r.DetailMissing {
		l := &lead{Bold: "The fix is not known yet.",
			Text: "The advisory's details could not be read, so PatchSeer does not know yet whether there is a fix. The next scan tries again."}
		if urgent {
			l.Text += " Until then, see the advisory for a workaround."
		}
		return l
	}
	if (card{Steps: steps}).HasCommand() {
		l := &lead{Bold: "There may be no fix yet.",
			Text: noFixFound + " If the command below finds nothing newer, there is probably nothing to install yet."}
		if urgent {
			l.Text += " Until there is, see the advisory for a workaround."
		}
		return l
	}
	if urgent {
		return &lead{Bold: "No fix is listed for your version yet.", Text: "A newer release may bring a fix. Until then, see the advisory for a workaround."}
	}
	return &lead{Bold: "No fix is listed for your version yet.", Text: "Nothing to do for now; a newer release may bring a fix."}
}

// HasCommand says whether any step has a command to copy.
func (c card) HasCommand() bool {
	for _, s := range c.Steps {
		if s.Command != "" {
			return true
		}
	}
	return false
}

// cmdNotes is a card's notes under its commands. A line above the command already says what to do
// when winget finds nothing, so wingetNote is left out beside one.
func cmdNotes(steps []fixStep, l *lead) []string {
	var out []string
	for _, n := range stepNotes(steps) {
		if l != nil && n == wingetNote {
			continue
		}
		out = append(out, n)
	}
	return out
}

// groupLead gives the group card its line. The members' waiting lines become one, with the oldest
// date. A "no fix" line moves up only when every member has that same line: otherwise it would speak
// for a member with a fix, or one not read, so each member keeps its own.
func groupLead(g *fixGroup) {
	g.Card.Lead, g.Card.NoFix = nil, true
	first, shared := g.Members[0].Lead, true
	for _, m := range g.Members {
		g.Card.NoFix = g.Card.NoFix && m.NoFix
		shared = shared && m.NoFix && *m.Lead == *first
	}
	for i := range g.Members {
		m := &g.Members[i]
		if m.Lead == nil {
			continue
		}
		if m.NoFix && !shared {
			if g.Card.HasCommand() { // the command is on the group card, above this member
				m.Lead = &lead{Bold: m.Lead.Bold, Text: noFixFound}
			}
			continue
		}
		if g.Card.Lead == nil || m.Lead.since.Before(g.Card.Lead.since) {
			g.Card.Lead = m.Lead
		}
		m.Lead = nil
	}
	g.Card.CmdNotes = cmdNotes(g.Card.Steps, g.Card.Lead)
}
