// Package findings is the findings store (spec §3.4): one record per advisory and installed item,
// with its tier (spec §6.4), and the urgent lifecycle of spec §7.4. Nothing a matcher produces is
// dropped: every finding is stored with its tier; non-urgent ones wait for milestone 4's digest.
package findings

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"regexp"
	"slices"
	"sort"
	"time"

	"github.com/patchseer/patchseer/internal/advisory"
)

// Tier: 1 urgent, 2 affects you, 3 possibly affects you. A lower number is more serious.
type Tier int

const (
	Urgent     Tier = 1
	AffectsYou Tier = 2
	Possibly   Tier = 3
)

func (t Tier) String() string {
	switch t {
	case Urgent:
		return "urgent"
	case AffectsYou:
		return "affects_you"
	case Possibly:
		return "possibly"
	}
	return "unknown"
}

// Reason codes: fixed text, why a finding has its tier.
const (
	ReasonExploitedAffected      = "exploited_affected"
	ReasonExploitedUnknown       = "exploited_version_unknown"
	ReasonMalicious              = "malicious"
	ReasonAffected               = "affected"
	ReasonNotComparable          = "version_not_comparable"
	ReasonVersionUnknown         = "version_unknown"
	ReasonRemovedFromStore       = "removed_from_store"
	ReasonRemovedFromMarketplace = "removed_from_marketplace"
	ReasonSingleVersions         = "single_versions_only" // the record lists single versions, none of them a limit (2026-12-23)
	ReasonProductNotice          = "product_notice"       // a notice in the product's own security feed (milestone 3c)
)

// Finding is what a matcher found. Product, What and Do are cleaned text built from parsed fields
// and fixed wording; Inputs are source IDs or the labels osv, kev-records, msrc-docs, update-check:
// an urgent item resolves only when every one of them was available (spec §7.4).
type Finding struct {
	Advisory  string   `json:"advisory"`
	Aliases   []string `json:"aliases,omitempty"`
	Item      string   `json:"item"`
	Reader    string   `json:"reader"`
	Tier      Tier     `json:"tier"`
	Reason    string   `json:"reason"`
	Product   string   `json:"product,omitempty"`
	Installed string   `json:"installed,omitempty"`
	Fixed     string   `json:"fixed,omitempty"`
	What      string   `json:"what,omitempty"`
	Do        string   `json:"do,omitempty"`
	Links     []string `json:"links,omitempty"`
	Inputs    []string `json:"inputs,omitempty"`
	// DetailMissing says the advisory's details could not be read: an empty Fixed then means the fix
	// is not known, not that none is listed.
	DetailMissing bool `json:"detail_missing,omitempty"`
	// NoPatch says the maker itself lists this PC as affected and has no fix out: there is nothing to
	// install, so no update command is offered.
	NoPatch bool `json:"no_patch,omitempty"`
	// Places is what exactly is affected, for comparing only: it is never shown. Empty means the
	// installed version, and the fix named for it.
	Places Places `json:"places,omitempty"`
}

// UrgentItem is an urgent finding's lifecycle: opened, acknowledged, back when what was acknowledged
// gets worse or after AckFor, resolved. Ask OpenUrgent and Acknowledged, not the dates.
type UrgentItem struct {
	ID         string    `json:"id"`
	OpenedAt   time.Time `json:"opened_at"`
	AckedAt    time.Time `json:"acked_at,omitzero"`
	AckPlaces  Places    `json:"ack_places,omitempty"` // what was affected when it was acknowledged
	AckReason  string    `json:"ack_reason,omitempty"` // and why it was urgent then
	BackFrom   time.Time `json:"back_from,omitzero"`   // the acknowledgement that ended
	BackWhy    string    `json:"back_why,omitempty"`   // an Ended code
	ResolvedAt time.Time `json:"resolved_at,omitzero"`
}

// Record is a stored finding. EPSS is the highest EPSS score among its CVE IDs, refreshed when the
// day's file is read (Score): it orders items within a tier and never decides one (spec §6.4).
type Record struct {
	Finding
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	// WaitingSince is when this installed version and this fix were first seen together: how long the
	// same update has been waiting. FirstSeen is older when an update in between was not enough.
	WaitingSince time.Time   `json:"waiting_since,omitzero"`
	InDigest     bool        `json:"in_digest"`
	Urgent       *UrgentItem `json:"urgent,omitempty"`
	EPSS         *float64    `json:"epss,omitempty"`
	SetAside     *SetAside   `json:"set_aside,omitempty"`
}

var cveID = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// cves is a record's advisory and aliases that are CVE IDs.
func (r *Record) cves() []string {
	var out []string
	for _, id := range append([]string{r.Advisory}, r.Aliases...) {
		if cveID.MatchString(id) {
			out = append(out, id)
		}
	}
	return out
}

// CVEs is every CVE ID the store names: the rows wanted from the EPSS file.
func (s Store) CVEs() map[string]bool {
	out := map[string]bool{}
	for _, r := range s {
		for _, id := range r.cves() {
			out[id] = true
		}
	}
	return out
}

// Score sets each record's EPSS to the highest score among its CVE IDs with a row, nil when none
// has one.
func (s Store) Score(scores map[string]advisory.EPSSScore) {
	for _, r := range s {
		r.EPSS = nil
		for _, id := range r.cves() {
			if sc, ok := scores[id]; ok && (r.EPSS == nil || sc.Score > *r.EPSS) {
				v := sc.Score
				r.EPSS = &v
			}
		}
	}
}

// KnownExploited is the CVEs the store knows as exploited through KEV: when KEV is unavailable in a
// run, this set stands, so a tier is never lowered by a missing input (3b minor m12).
func (s Store) KnownExploited() map[string]bool {
	out := map[string]bool{}
	for _, r := range s {
		if (r.Reason == ReasonExploitedAffected || r.Reason == ReasonExploitedUnknown || r.Reason == ReasonSingleVersions) && slices.Contains(r.Inputs, "kev") {
			for _, id := range r.cves() {
				out[id] = true
			}
		}
	}
	return out
}

// Store is every record, by Key.
type Store map[string]*Record

func Key(advisory, item string) string { return advisory + "|" + item }

// UrgentID is the first 8 hex digits of the key's SHA-256: what `patchseer ack` is typed with.
func UrgentID(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])[:8]
}

// Changes counts what one run's Apply changed.
type Changes struct{ New, Escalated, Opened, Resolved, Rekeyed, Returned, AckEnded int }

const keepFor = 180 * 24 * time.Hour

// Apply records one run's findings. Findings with one key merge to the most serious tier, their
// inputs and aliases joined (an item found by two matchers resolves only when both were sound). A
// key not stored before is New; a more serious tier than stored is Escalated and reported again
// (InDigest false). A record at Urgent without an open urgent item gets one (Opened; a resolved one
// reopens, and an acknowledged one that got worse: endAck). An open urgent item absent this run is
// resolved only when canResolve says its reader and every input were sound this run (spec §7.4): a
// failed input never resolves anything.
func (s Store) Apply(now time.Time, found []Finding, canResolve func(Record) bool) Changes {
	var c Changes
	merged := map[string]Finding{}
	for _, f := range found {
		k := Key(f.Advisory, f.Item)
		prev, ok := merged[k]
		if !ok {
			merged[k] = f
			continue
		}
		m := prev
		switch {
		case f.Tier < prev.Tier: // its places alone: the other's are not known to be this serious
			m = f
		case f.Tier == prev.Tier:
			// The surer one speaks, whatever order they were read in; of two as sure, the one with a fix:
			// "no fix" would hide it.
			if a, b := weight(prev.Reason), weight(f.Reason); b > a || a == b && prev.Fixed == "" && f.Fixed != "" {
				m = f
			}
			m.Places = mergedPlaces(prev, f)
		}
		m.Inputs = union(prev.Inputs, f.Inputs)
		m.Aliases = union(prev.Aliases, f.Aliases)
		merged[k] = m
	}
	keys := make([]string, 0, len(merged))
	for k := range merged {
		keys = append(keys, k)
	}
	sort.Strings(keys) // a stored record is re-keyed to one finding only, the same one each time
	for _, k := range keys {
		f := merged[k]
		rec, ok := s[k]
		if !ok {
			// A detail read a run late names the same vulnerability under another ID (a GHSA ID
			// first, its CVE once the detail is read): the stored record of the same item moves to
			// the new key, its first-seen date and urgent item kept (spec §3.4; 3b minor m6).
			if old := s.aliasOf(f, merged); old != "" {
				rec, ok = s[old], true
				delete(s, old)
				s[k] = rec
				c.Rekeyed++
			}
		}
		switch {
		case !ok:
			rec = &Record{Finding: f, FirstSeen: now}
			s[k] = rec
			c.New++
		case f.Tier < rec.Tier:
			c.Escalated++
			rec.InDigest = false
		}
		if rec.WaitingSince.IsZero() || rec.Installed != f.Installed || rec.Fixed != f.Fixed {
			rec.WaitingSince = now
		}
		fixCame := rec.NoPatch && !f.NoPatch // there is something to install at last: news, whatever was said before
		rec.learnAck()
		urgent := rec.Urgent
		rec.Finding, rec.LastSeen, rec.Urgent = f, now, urgent
		if fixCame {
			rec.InDigest = false
		}
		switch why := rec.endAck(UrgentID(k), now, fixCame); {
		case why != "":
			c.AckEnded++
			if why != EndedTime {
				c.Opened++
			}
		case rec.Tier == Urgent && (rec.Urgent == nil || !rec.Urgent.ResolvedAt.IsZero()):
			rec.Urgent = &UrgentItem{ID: UrgentID(k), OpenedAt: now}
			c.Opened++
		}
		if rec.endSetAside(now) {
			c.Returned++
			if fixCame && rec.SetAside.Ended == EndedCopy { // the CVE's own document names its place by build
				rec.SetAside.Ended = EndedFix
			}
		}
	}
	for k, rec := range s {
		if _, seen := merged[k]; seen || rec.Urgent == nil || !rec.Urgent.ResolvedAt.IsZero() {
			continue
		}
		if canResolve(*rec) {
			rec.Urgent.ResolvedAt = now
			c.Resolved++
		}
	}
	return c
}

// aliasOf is the key of a stored record of f's item whose advisory is one of f's aliases, or
// whose aliases name f's advisory, and that no finding this run keeps under its own key; "" when
// there is none. Only the same item: the same alias on another item is another finding.
func (s Store) aliasOf(f Finding, merged map[string]Finding) string {
	keys := make([]string, 0, len(s))
	for k := range s {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		r := s[k]
		if _, current := merged[k]; current || r.Item != f.Item {
			continue
		}
		if slices.Contains(f.Aliases, r.Advisory) || slices.Contains(r.Aliases, f.Advisory) {
			return k
		}
	}
	return ""
}

func union(a, b []string) []string {
	out := slices.Clone(a)
	for _, x := range b {
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}

var (
	ErrUnknownID   = errors.New("no open urgent item has this ID")
	ErrAmbiguousID = errors.New("more than one open urgent item has this ID")
)

// Ack acknowledges an open urgent item by its 8-digit ID, and remembers what that covered.
func (s Store) Ack(id string, now time.Time) (*Record, error) {
	var match []*Record
	for _, r := range s {
		if r.OpenUrgent(now) && r.Urgent.ID == id {
			match = append(match, r)
		}
	}
	switch len(match) {
	case 0:
		return nil, ErrUnknownID
	case 1:
		r := match[0]
		r.Urgent = &UrgentItem{ID: id, OpenedAt: r.Urgent.OpenedAt, AckedAt: now, AckPlaces: maps.Clone(r.places()), AckReason: r.Reason}
		return r, nil
	}
	return nil, ErrAmbiguousID
}

// Open lists the open urgent items (OpenUrgent), by EPSS score, highest first and unscored last, then
// by OpenedAt, then key; and the acknowledged ones, by OpenedAt, then key.
func (s Store) Open(now time.Time) (open, acked []*Record) {
	for _, r := range s {
		switch {
		case r.OpenUrgent(now):
			open = append(open, r)
		case r.Acknowledged(now):
			acked = append(acked, r)
		}
	}
	sort.SliceStable(open, func(i, j int) bool {
		a, b := open[i].EPSS, open[j].EPSS
		switch {
		case a != nil && b != nil && *a != *b:
			return *a > *b
		case (a == nil) != (b == nil):
			return b == nil // a scored item before an unscored one
		}
		if !open[i].Urgent.OpenedAt.Equal(open[j].Urgent.OpenedAt) {
			return open[i].Urgent.OpenedAt.Before(open[j].Urgent.OpenedAt)
		}
		return Key(open[i].Advisory, open[i].Item) < Key(open[j].Advisory, open[j].Item)
	})
	for _, list := range [][]*Record{acked} {
		sort.Slice(list, func(i, j int) bool {
			if !list[i].Urgent.OpenedAt.Equal(list[j].Urgent.OpenedAt) {
				return list[i].Urgent.OpenedAt.Before(list[j].Urgent.OpenedAt)
			}
			return Key(list[i].Advisory, list[i].Item) < Key(list[j].Advisory, list[j].Item)
		})
	}
	return open, acked
}

// ForDigest lists the records not yet in a digest (new, or escalated since: Apply clears InDigest)
// at AffectsYou and at Possibly, each by EPSS score, highest first and unscored last, then by
// FirstSeen, then key. Urgent records are the digest's "open" list (Open), not these; a finding set
// aside is counted in the coverage notes instead.
func (s Store) ForDigest(now time.Time) (affects, possibly []*Record) {
	for _, r := range s {
		switch {
		case r.InDigest, r.IsSetAside(now):
		case r.Tier == AffectsYou:
			affects = append(affects, r)
		case r.Tier == Possibly:
			possibly = append(possibly, r)
		}
	}
	for _, list := range [][]*Record{affects, possibly} {
		sort.SliceStable(list, func(i, j int) bool {
			a, b := list[i].EPSS, list[j].EPSS
			switch {
			case a != nil && b != nil && *a != *b:
				return *a > *b
			case (a == nil) != (b == nil):
				return b == nil
			}
			if !list[i].FirstSeen.Equal(list[j].FirstSeen) {
				return list[i].FirstSeen.Before(list[j].FirstSeen)
			}
			return Key(list[i].Advisory, list[i].Item) < Key(list[j].Advisory, list[j].Item)
		})
	}
	return affects, possibly
}

// MarkInDigest records that every record has been in a written digest: the urgent ones under
// "open", the others under their tier.
func (s Store) MarkInDigest() {
	for _, r := range s {
		r.InDigest = true
	}
}

// Prune drops records not seen for 180 days, except unresolved urgent items.
func (s Store) Prune(now time.Time) {
	for k, r := range s {
		if r.Urgent != nil && r.Urgent.ResolvedAt.IsZero() {
			continue
		}
		if now.Sub(r.LastSeen) > keepFor {
			delete(s, k)
		}
	}
}

// Count is the number of records of tier t seen since seenSince.
func (s Store) Count(t Tier, seenSince time.Time) int {
	n := 0
	for _, r := range s {
		if r.Tier == t && !r.LastSeen.Before(seenSince) {
			n++
		}
	}
	return n
}
