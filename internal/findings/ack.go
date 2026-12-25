package findings

import (
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/patchseer/patchseer/internal/version"
)

// AckFor is how long an acknowledgement lasts when nothing changes: as long as a set-aside.
const AckFor = SetAsideFor

// Why an acknowledgement ended, or does not hold now, beside the set-aside's codes.
const (
	EndedWorse = "confirmed"  // the flaw is now confirmed, or flagged as malicious
	EndedClock = "clock_back" // it is dated in the future: it holds again when the clock is right
)

// OpenUrgent says whether the finding is an urgent item that nobody has dealt with: not resolved, and
// with no acknowledgement in force. One dated in the future hides nothing: a clock is wrong, now or
// when it was made. That, and one that ran out, open the item only while it is still urgent.
func (r *Record) OpenUrgent(now time.Time) bool {
	u := r.Urgent
	if u == nil || !u.ResolvedAt.IsZero() {
		return false
	}
	return u.AckedAt.IsZero() || r.Tier == Urgent && (u.AckedAt.After(now) || !now.Before(u.AckedAt.Add(AckFor)))
}

// Acknowledged says whether the finding is urgent and an acknowledgement keeps it quiet now. One
// whose tier has dropped is neither open nor acknowledged: its tier's own list shows it.
func (r *Record) Acknowledged(now time.Time) bool {
	return r.Urgent != nil && r.Urgent.ResolvedAt.IsZero() && r.Tier == Urgent && !r.OpenUrgent(now)
}

// Back says when an open item was acknowledged before, and why that ended; "" when it never was. It
// covers the 90th day before a scan has recorded it.
func (r *Record) Back(now time.Time) (from time.Time, why string) {
	switch u := r.Urgent; {
	case !r.OpenUrgent(now):
		return time.Time{}, ""
	case u.AckedAt.After(now):
		return u.AckedAt, EndedClock
	case !u.AckedAt.IsZero():
		return u.AckedAt, EndedTime
	default:
		return u.BackFrom, u.BackWhy
	}
}

// endedWords is why a finding the user had dealt with is back.
var endedWords = map[string]string{
	EndedUrgent: "attackers are now using it or it was flagged as malicious",
	EndedCopy:   "another version or copy is affected",
	EndedFix:    "a fixed version is now named, or a different one",
	EndedWorse:  "it is now confirmed to affect you, or was flagged as malicious",
	EndedTime:   "90 days have passed",
	EndedClock:  "the clock of this computer is set to an earlier date",
}

// EndedWords is an Ended code in words. A code it does not know is never repeated: the store is a
// file any program running as the user can write.
func EndedWords(code string) string {
	if words, ok := endedWords[code]; ok {
		return words
	}
	return "something about it changed"
}

// BackNote is the sentence that says an open item was acknowledged before and why it is back; ""
// when it never was. The page, URGENT.md and the digest all say it.
func (r *Record) BackNote(now time.Time, loc *time.Location) string {
	from, why := r.Back(now)
	if why == "" {
		return ""
	}
	return "You acknowledged this on " + from.In(loc).Format("2006-01-02") + ". It is back because " + EndedWords(why) + "."
}

// learnAck gives an acknowledgement from before 2026-12-24 what it covered: what the last scan
// stored. Without it the first scan could only guess, and would call everything a change.
func (r *Record) learnAck() {
	if u := r.Urgent; u != nil && !u.AckedAt.IsZero() && u.AckReason == "" {
		u.AckPlaces, u.AckReason = maps.Clone(r.places()), r.Reason
	}
}

// endAck ends an acknowledgement that what this run found no longer fits, and gives the code why; ""
// when it stands. Something worse opens the item again as news (OpenedAt is now, so it pops up); 90
// days alone only list it again. A run that learned less ends nothing.
func (r *Record) endAck(id string, now time.Time, fixCame bool) string {
	u := r.Urgent
	if u == nil || !u.ResolvedAt.IsZero() || u.AckedAt.IsZero() {
		return ""
	}
	if u.AckedAt.After(now) { // open while the clock is wrong; one such scan must not wipe what the user decided
		return ""
	}
	over := !now.Before(u.AckedAt.Add(AckFor))
	if r.Tier != Urgent {
		if over { // urgent again one day is news
			r.Urgent = nil
		}
		return ""
	}
	places := u.AckPlaces
	if r.Reason == ReasonExploitedUnknown {
		places = places.updated(r.places())
	}
	code := places.changed(r.places())
	switch {
	case fixCame:
		code = EndedFix
	case weight(r.Reason) > weight(u.AckReason):
		code = EndedWorse
	}
	switch {
	case code != "":
		r.Urgent = &UrgentItem{ID: id, OpenedAt: now, BackFrom: u.AckedAt, BackWhy: code}
	case over:
		code = EndedTime
		r.Urgent = &UrgentItem{ID: u.ID, OpenedAt: u.OpenedAt, BackFrom: u.AckedAt, BackWhy: code}
	default:
		if !maps.EqualFunc(places, u.AckPlaces, slices.Equal[[]string]) {
			u.AckReason = r.Reason // nobody has seen the newer version confirmed: the day it is, that is news
		}
		u.AckPlaces = places
		return ""
	}
	r.InDigest = false
	return code
}

// weight orders the reasons an item is urgent by how sure they are.
func weight(reason string) int {
	switch reason {
	case ReasonMalicious:
		return 3
	case ReasonExploitedAffected:
		return 2
	case ReasonExploitedUnknown:
		return 1
	}
	return 0
}

// updated is checked with each place that is gone replaced by the newer version of the same thing
// that stands in for it, one for one, its known fixes kept. It is for a flaw whose version could not
// be compared: the user looked at the old version, the newer one is no less safe, and saying so at
// every update would be a false alarm each time. Its limits: a copy removed earlier can stand for a
// newer one that comes later (a run that learned less is no news, so the place is kept), and two
// copies of one version are one place, so updating one of them alone looks like a second copy.
func (checked Places) updated(now Places) Places {
	out := maps.Clone(checked)
	var gone []string
	for _, where := range slices.SortedFunc(maps.Keys(checked), byVersion) {
		if _, still := now[where]; !still {
			gone = append(gone, where)
		}
	}
	for _, where := range slices.SortedFunc(maps.Keys(now), byVersion) {
		if _, known := checked[where]; known {
			continue
		}
		if i := slices.IndexFunc(gone, func(old string) bool { return newerOf(where, old) }); i >= 0 {
			out[where] = out[gone[i]]
			delete(out, gone[i])
			gone = slices.Delete(gone, i, i+1)
		}
	}
	return out
}

// byVersion orders places from the oldest version, so that two updated together each find their own.
func byVersion(a, b string) int {
	va, _, _ := strings.Cut(a, "|")
	vb, _, _ := strings.Cut(b, "|")
	if cmp, ok := version.Loose(va, vb); ok && cmp != 0 {
		return cmp
	}
	return strings.Compare(a, b)
}

// newerOf says whether where is the same thing as old ("version", or "version|file") at a newer
// version. Versions that cannot be put in order are not.
func newerOf(where, old string) bool {
	v, file, _ := strings.Cut(where, "|")
	oldV, oldFile, _ := strings.Cut(old, "|")
	cmp, ok := version.Loose(v, oldV)
	return ok && cmp > 0 && file == oldFile
}
