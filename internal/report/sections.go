package report

import (
	"time"

	"github.com/patchseer/patchseer/internal/findings"
)

// section is the part of the page a finding is shown in.
type section int

const (
	inNone section = iota
	inFixNow
	inAcked
	inFixSoon
	inAside
	inWatching
)

// matchTimes gives the last-seen time of what the page shows as current, and of the match before it.
// The store keeps every match's findings (a finding that is not urgent is never deleted), so "not
// seen this time" alone means the whole history. Only a scan that matched and still failed carries
// the match before it (prev), as not rechecked; a scan that did not match shows the last one that did
// (review, 2026-12-09).
func matchTimes(in Input) (cur, prev time.Time) {
	cur = in.LastMatched
	if cur.IsZero() {
		cur = maxLastSeen(in.Store)
	}
	if matchedThisScan(in) && scanIncomplete(in) {
		prev = lastSeenBefore(in.Store, cur)
	}
	return cur, prev
}

func sectionOf(r *findings.Record, cur, prev, now time.Time) section {
	seen := !cur.IsZero() && r.LastSeen.Equal(cur)
	switch {
	case r.OpenUrgent(now):
		return inFixNow
	case r.Acknowledged(now):
		return inAcked
	case r.Tier == findings.AffectsYou && (seen || !prev.IsZero() && r.LastSeen.Equal(prev)):
		if r.IsSetAside(now) {
			return inAside
		}
		return inFixSoon
	case r.Tier == findings.Possibly && seen:
		return inWatching
	}
	return inNone
}

// FixSoonPrograms counts what the weekly pop-up speaks of: the programs in the page's "Fix soon", by
// the page's own rule, that have a fix named. A flaw with no fix yet stays on the page, and is no
// reason to nag every week (review, 2026-12-23). 0 when the findings could not be read.
func FixSoonPrograms(in Input) int {
	if !in.StoreOK {
		return 0
	}
	cur, prev := matchTimes(in)
	programs := map[string]bool{}
	for _, r := range in.Store {
		if r != nil && r.Fixed != "" && sectionOf(r, cur, prev, in.Now) == inFixSoon {
			name, _ := oneLine(r.Product)
			if r.Item == "windows" { // its cards name it by release or by family
				name = "Windows"
			}
			programs[name] = true
		}
	}
	return len(programs)
}

// popupNote says why a Windows pop-up was not, or could not be, shown; "" when there is nothing to
// say. An urgent one speaks first.
func popupNote(sc *Scan) string {
	if sc == nil {
		return ""
	}
	for _, code := range []string{sc.PopupUrgent, sc.PopupWeekly, sc.PopupNewVersion} {
		switch code {
		case "failed", "pending":
			return "A pop-up could not be shown; PatchSeer tries again at the next scan."
		case "turned_off":
			return "Windows has pop-ups turned off for PatchSeer. To get them: Settings > System > Notifications > PatchSeer."
		case "all_turned_off":
			return "Windows has all notifications turned off. To get PatchSeer's pop-ups: Settings > System > Notifications."
		case "blocked_by_policy":
			return "This PC's policy does not allow pop-ups. What they would say is on this page."
		case "dropped":
			return "A pop-up about something urgent could not be shown for 7 days and is no longer tried. It is on this page."
		case "not_registered":
			return "Pop-ups need one setup step: run patchseer install."
		case "unchecked":
			return "PatchSeer could not check whether Windows would show its pop-ups."
		}
	}
	return ""
}
