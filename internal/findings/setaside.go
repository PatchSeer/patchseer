package findings

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/patchseer/patchseer/internal/version"
)

// SetAside is the user's decision that one finding is checked, with what was true when it was made
// (spec §7.4, amended by the set-aside plan). It hides exactly that: Apply ends it when the finding
// becomes urgent, when a copy or version not checked is affected, when a fix is named, or after 90
// days. EndedAt and Ended stay on the record, so the page can say why the finding is back.
type SetAside struct {
	At      time.Time `json:"at"`
	Why     string    `json:"why,omitempty"`
	Places  Places    `json:"places"` // what was affected then
	EndedAt time.Time `json:"ended_at,omitzero"`
	Ended   string    `json:"ended,omitempty"`
}

// SetAsideFor is how long a set-aside lasts when nothing changes.
const SetAsideFor = 90 * 24 * time.Hour

// MaxSetAsideIDs is how many findings one set-aside or bring-back command names.
const MaxSetAsideIDs = 40

// Why a set-aside ended: fixed codes.
const (
	EndedUrgent = "urgent"
	EndedCopy   = "another_copy"
	EndedFix    = "fix_named"
	EndedTime   = "expired"
)

// Places is what a finding affects: each place (an installed version, or a package's
// "version|file") with the fixed versions named for it.
type Places map[string][]string

// Add records where, and the fix named for it when there is one.
func (p Places) Add(where, fixed string) {
	list := p[where]
	if fixed != "" && !slices.Contains(list, fixed) {
		list = append(list, fixed)
		slices.Sort(list)
	}
	p[where] = list
}

// places is the finding's Places, or its installed version alone.
func (f Finding) places() Places {
	if len(f.Places) > 0 {
		return f.Places
	}
	p := Places{}
	p.Add(f.Installed, f.Fixed)
	return p
}

// mergedPlaces is the places of two findings of one key and tier: nothing when both speak of one
// install and one fix.
func mergedPlaces(a, b Finding) Places {
	if len(a.Places) == 0 && len(b.Places) == 0 && a.Installed == b.Installed && a.Fixed == b.Fixed {
		return nil
	}
	out := Places{}
	for _, f := range []Finding{a, b} {
		for where, fixes := range f.places() {
			out.Add(where, "")
			for _, x := range fixes {
				out.Add(where, x)
			}
		}
	}
	return out
}

// changed says how now differs from what was checked: EndedCopy for a place that was not there,
// EndedFix for a fix not named for that place then, "" for neither. What is gone is no change: a
// run that learned less (a folder not read, a version or a fix not known) ends nothing.
func (checked Places) changed(now Places) string {
	code := ""
	for where, fixes := range now {
		before, ok := checked[where]
		if !ok && strings.TrimSpace(where) != "" {
			return EndedCopy
		}
		if ok && slices.ContainsFunc(fixes, func(x string) bool {
			return !slices.ContainsFunc(before, func(y string) bool { return sameFix(x, y) })
		}) {
			code = EndedFix
		}
	}
	return code
}

// sameFix says whether two sources name one fix: "v2.50.1" is 2.50.1.
func sameFix(a, b string) bool {
	cmp, ok := version.Loose(a, b)
	return a == b || ok && cmp == 0
}

// Shown is a short code for what a list of findings affects: the page puts it in its command, so
// that a command copied from an old page cannot set aside something it did not show.
func Shown(recs []*Record) string {
	h := sha256.New()
	for _, r := range recs {
		b, _ := json.Marshal([]any{Key(r.Advisory, r.Item), r.places()}) // a map is written in key order
		h.Write(append(b, '\n'))
	}
	return hex.EncodeToString(h.Sum(nil)[:4])
}

// IsSetAside says whether the finding is hidden from "Fix soon" now. Anything unexpected shows it:
// another tier, an ended set-aside, 90 days gone, or a date in the future (the store is a file any
// program running as the user can write).
func (r *Record) IsSetAside(now time.Time) bool {
	sa := r.SetAside
	return sa != nil && r.Tier == AffectsYou && sa.EndedAt.IsZero() && !sa.At.After(now) && now.Before(sa.At.Add(SetAsideFor))
}

// endSetAside ends a set-aside that what this run found no longer fits, and reports whether it did.
// A run that learned less (fewer copies, no fix named) ends nothing: a source that failed is not a
// change in what was checked.
func (r *Record) endSetAside(now time.Time) bool {
	sa := r.SetAside
	if sa == nil || !sa.EndedAt.IsZero() {
		return false
	}
	if sa.At.After(now) { // a date nobody chose: it hides nothing, and must not start to later
		r.SetAside = nil
		return false
	}
	code := ""
	if r.Tier == AffectsYou {
		code = sa.Places.changed(r.places())
	}
	switch {
	case r.Tier == Urgent:
		code = EndedUrgent
	case code == "" && !now.Before(sa.At.Add(SetAsideFor)):
		code = EndedTime
	}
	if code == "" {
		return false
	}
	sa.Ended = code
	sa.EndedAt = now
	r.InDigest = false
	return true
}

// SetAside sets aside every finding with one of ids (UrgentID of its key), or none of them: one ID
// that is not a finding to fix soon refuses the list.
func (s Store) SetAside(ids []string, why string, now time.Time) ([]*Record, error) {
	recs, err := s.byID(ids, func(r *Record) bool { return r.Tier == AffectsYou && !r.OpenUrgent(now) }, "no finding to fix soon has the ID ", now)
	if err != nil {
		return nil, err
	}
	for _, r := range recs {
		reason := why
		if reason == "" && r.IsSetAside(now) { // set aside again: the reason given before stands
			reason = r.SetAside.Why
		}
		r.SetAside = &SetAside{At: now, Why: reason, Places: maps.Clone(r.places())}
	}
	return recs, nil
}

// BringBack ends the set-aside of every finding with one of ids, or of none of them.
func (s Store) BringBack(ids []string, now time.Time) ([]*Record, error) {
	recs, err := s.byID(ids, func(r *Record) bool { return r.IsSetAside(now) }, "no finding set aside has the ID ", now)
	if err != nil {
		return nil, err
	}
	for _, r := range recs {
		r.SetAside = nil
	}
	return recs, nil
}

// byID is the one record that fits for each ID, in the IDs' order.
func (s Store) byID(ids []string, fits func(*Record) bool, none string, now time.Time) ([]*Record, error) {
	if len(ids) == 0 {
		return nil, errors.New("no ID given")
	}
	found := map[string][]*Record{}
	urgent := map[string]bool{}
	for k, r := range s {
		id := UrgentID(k)
		if !slices.Contains(ids, id) {
			continue
		}
		if fits(r) {
			found[id] = append(found[id], r)
		} else if r.OpenUrgent(now) { // ack is its command
			urgent[id] = true
		}
	}
	var out []*Record
	for _, id := range ids {
		switch n := len(found[id]); {
		case n == 1:
			out = append(out, found[id][0])
		case n > 1:
			return nil, fmt.Errorf("more than one finding has the ID %s", id)
		case urgent[id]:
			return nil, fmt.Errorf("%s is an urgent item: use ack", id)
		default:
			return nil, errors.New(none + id)
		}
	}
	return out, nil
}

// CountSetAside is how many findings seen since seenSince are set aside now.
func (s Store) CountSetAside(now, seenSince time.Time) int {
	n := 0
	for _, r := range s {
		if r.IsSetAside(now) && !r.LastSeen.Before(seenSince) {
			n++
		}
	}
	return n
}
