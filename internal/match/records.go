package match

import (
	"sort"
	"strings"
	"time"

	"github.com/patchseer/patchseer/internal/advisory"
	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/translate"
	"github.com/patchseer/patchseer/internal/version"
)

// programRecordsKeep is how long a kept record stays after it was last kept from a bundle.
const programRecordsKeep = 180 * 24 * time.Hour

// singlesFor is how long after its publication a record that lists single versions only is shown.
const singlesFor = 30 * 24 * time.Hour

// ProgramRecord is a CVE record the daily bundle held for a watched program (state\
// program-records.json), and when it was last kept.
type ProgramRecord struct {
	Record advisory.CVERecord `json:"record"`
	Seen   time.Time          `json:"seen"`
	Day    string             `json:"day,omitempty"` // the bundle day it came from
}

// KeepsRecord is the bundle's filter: a record is kept when it is not REJECTED and names, under the
// rules Programs uses, a product of a watched translation entry. The version is not consulted: the
// record is re-matched every run, so an update resolves its finding.
func KeepsRecord(entries []translate.Entry) func(advisory.CVERecord) bool {
	var watched []translate.Entry
	for _, e := range entries {
		if e.Status == "watched" {
			watched = append(watched, e)
		}
	}
	return func(r advisory.CVERecord) bool {
		if strings.EqualFold(r.State, "REJECTED") {
			return false
		}
		for _, e := range watched {
			if len(recordProducts(e, r)) > 0 {
				return true
			}
		}
		return false
	}
}

// Records matches watched programs against the kept bundle records (spec §6.1): a record that says
// affected is "affects you" with its fix, one that cannot be compared is "possibly", and either is
// urgent when exploited: KEV lists it, or (Question 33, with adpExploited) CISA's ADP marks its
// exploitation active. A record that reads "not affected" only because it lists single versions is a
// "could not tell" for singlesFor, until the installed version goes up: stored, the findings of the
// scans before this one, says whether it did.
func Records(items []inventory.Item, entries []translate.Entry, recs map[string]ProgramRecord, kev map[string]bool, adpExploited bool, stored findings.Store, now time.Time) ([]findings.Finding, Coverage) {
	cov := Coverage{Area: AreaPrograms, Status: StatusNotPresent}
	// Every stored record is read whole this run, a REJECTED one too (it answers "no finding"), with
	// or without a watched program (Question 52).
	cov.Read = make(map[string]bool, len(recs))
	ids := make([]string, 0, len(recs))
	for id := range recs {
		ids = append(ids, id)
		cov.Read[id] = true
	}
	pairs := watchedPairs(items, entries)
	if len(pairs) == 0 {
		return nil, cov
	}
	cov.Status = StatusChecked
	sort.Strings(ids)
	var out []findings.Finding
	for _, id := range ids {
		r := recs[id].Record
		if strings.EqualFold(r.State, "REJECTED") {
			continue
		}
		cov.Examined++
		viaKEV := kev[r.ID]
		exploited := viaKEV || (adpExploited && r.Exploitation == "active")
		for _, p := range pairs {
			v, fixed, newer, matched := settle(p.e, r.ID, p.it)(recordVerdict(p.e, p.it, r, false))
			if !matched {
				continue
			}
			if v == advisory.NotAffected {
				if singlesOnly(p, r, now) && !updatedSince(p, pairs, stored, r.Published) {
					out = append(out, singlesFinding(p, r, exploited, viaKEV))
				}
				continue
			}
			out = append(out, recordFinding(p.e, p.it, r.ID, v, fixed, newer, exploited, viaKEV))
		}
	}
	return out, cov
}

// recordFinding keys the item as Programs does, so a CVE found through KEV and through the bundle
// for one program merges into one record.
func recordFinding(e translate.Entry, it inventory.Item, id string, v advisory.Verdict, fixed string, newer, exploited, viaKEV bool) findings.Finding {
	f := findings.Finding{Advisory: id, Item: "program:" + e.Key, Reader: "programs", Product: it.Name, Installed: InstalledVersion(it),
		What: id + " names " + it.Name, Links: []string{"https://www.cve.org/CVERecord?id=" + id},
		Inputs: []string{"cve-bundle", "translations"}} // found through the list: it clears only while a list loads
	if it.Kind == inventory.KindStoreApp {
		f.Reader = "store_apps"
	}
	if exploited {
		f.What = "Actively exploited: " + id
	}
	switch {
	case v == advisory.Affected && exploited:
		f.Tier, f.Reason = findings.Urgent, findings.ReasonExploitedAffected
	case v == advisory.Affected:
		f.Tier, f.Reason = findings.AffectsYou, findings.ReasonAffected
	case exploited:
		f.Tier, f.Reason = findings.Urgent, findings.ReasonExploitedUnknown
	default:
		f.Tier, f.Reason = findings.Possibly, findings.ReasonNotComparable
	}
	switch {
	case v == advisory.Affected && fixed != "":
		f.Fixed, f.Do = fixed, "Update "+it.Name+" to "+fixed+" or later"
	case v == advisory.Affected:
		f.Do = "Update " + it.Name + ": the advisory names no fixed version"
	default:
		f.Do = notComparable(it.Name, newer)
	}
	if viaKEV {
		f.Inputs = append(f.Inputs, "kev")
	}
	return f
}

// singlesOnly: the record was published within singlesFor, and one of its products the entry names
// lists single versions only, one of them older than the installed one on its major line.
func singlesOnly(p pair, r advisory.CVERecord, now time.Time) bool {
	published, err := time.Parse(time.DateOnly, r.Published)
	if err != nil || now.Sub(published) > singlesFor {
		return false
	}
	for _, product := range recordProducts(p.e, r) {
		if product.OnlyOlderSingles(InstalledVersion(p.it)) {
			return true
		}
	}
	return false
}

// updatedSince: a scan after the day the record was published saw an older version of the program,
// and that version is gone now. Whether the update had the fix is not known; that it was looked for
// and installed is all this card can ask. A card dropped here is never stored at the new version, so
// its own record keeps it dropped.
func updatedSince(p pair, pairs []pair, stored findings.Store, published string) bool {
	day, err := time.Parse(time.DateOnly, published)
	if err != nil {
		return false
	}
	installed := InstalledVersion(p.it)
	for _, r := range stored {
		if r == nil || r.Item != "program:"+p.e.Key || r.LastSeen.Before(day.AddDate(0, 0, 1)) {
			continue
		}
		if c, ok := version.Loose(r.Installed, installed); !ok || c >= 0 {
			continue
		}
		still := false // two versions side by side: the older one is not an update
		for _, q := range pairs {
			still = still || q.e.Key == p.e.Key && InstalledVersion(q.it) == r.Installed
		}
		if !still {
			return true
		}
	}
	return false
}

// singlesFinding is the "could not tell" card: "possibly", or "affects you" (the page's "Fix soon")
// when the flaw is rated critical or is exploited. Never urgent: the record as written says "not
// affected" (decided 2026-12-23).
func singlesFinding(p pair, r advisory.CVERecord, exploited, viaKEV bool) findings.Finding {
	f := recordFinding(p.e, p.it, r.ID, advisory.Unknown, "", false, exploited, viaKEV)
	f.Tier, f.Reason = findings.Possibly, findings.ReasonSingleVersions
	critical := r.Severity == "CRITICAL"
	if critical || exploited {
		f.Tier = findings.AffectsYou
	}
	if critical && !exploited {
		f.What += ", and is rated critical"
	}
	f.Do = "Could not tell, check the advisory: it lists single versions of " + p.it.Name + " only, and does not say whether " + f.Installed + " is affected"
	return f
}

// PruneProgramRecords drops the records last kept over 180 days ago.
func PruneProgramRecords(recs map[string]ProgramRecord, now time.Time) {
	for id, r := range recs {
		if now.Sub(r.Seen) > programRecordsKeep {
			delete(recs, id)
		}
	}
}
