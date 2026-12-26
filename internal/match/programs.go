package match

import (
	"strings"

	"github.com/patchseer/patchseer/internal/advisory"
	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/records"
	"github.com/patchseer/patchseer/internal/translate"
)

// Programs matches installed programs against KEV (spec §6.1: KEV has no versions), through the
// watched translation entries and each KEV entry's CVE record. A KEV entry whose record is not
// stored yet gives no finding: it is counted, and the area is not fully checked (Question 25). A
// match whose version the record says is affected is urgent (exploited, affected); one it cannot
// compare is urgent "check your version" (spec §6.4); one it says is not affected is no finding.
func Programs(items []inventory.Item, entries []translate.Entry, kev []advisory.KEVEntry, recs map[string]records.CVEEntry) ([]findings.Finding, Coverage) {
	cov := Coverage{Area: AreaPrograms, Status: StatusNotPresent}
	pairs := watchedPairs(items, entries)
	if len(pairs) == 0 {
		return nil, cov
	}
	cov.Status = StatusChecked
	var out []findings.Finding
	for _, k := range kev {
		r, ok := recs[k.CVE]
		if !ok || r.Waiting() { // a given-up record goes on: matched by its KEV names (Question 54)
			cov.Cause("kev_records_pending")
			continue
		}
		if strings.EqualFold(r.Record.State, "REJECTED") {
			continue
		}
		cov.Examined++
		for _, p := range pairs {
			v, fixed, newer, matched := settle(p.e, k.CVE, p.it)(programVerdict(p.e, p.it, k, r))
			if !matched || v == advisory.NotAffected {
				continue
			}
			out = append(out, programFinding(p.e, p.it, k, v, fixed, newer))
		}
	}
	return out, cov
}

// pair is a watched translation entry and the installed program or Store app it names.
type pair struct {
	e  translate.Entry
	it inventory.Item
}

// watchedPairs pairs each installed program and Store app with the watched entry of its key.
func watchedPairs(items []inventory.Item, entries []translate.Entry) []pair {
	watched := map[string]translate.Entry{}
	for _, e := range entries {
		if e.Status == "watched" {
			watched[e.Key] = e
		}
	}
	var pairs []pair
	for _, it := range items {
		if it.Kind != inventory.KindProgram && it.Kind != inventory.KindStoreApp {
			continue
		}
		if it.Extra["sparse"] == "1" { // a stand-in for the desktop program: its version is not the product's (Question 48)
			continue
		}
		if e, ok := watched[translate.Key(it.Name, it.Publisher)]; ok {
			pairs = append(pairs, pair{e, it})
		}
	}
	return pairs
}

// programVerdict judges a KEV entry's record. A record naming nothing usable (every product n/a,
// or no record at all) falls back to KEV's own vendor and product, and then the version cannot be
// compared (probe finding 8); otherwise recordVerdict decides.
func programVerdict(e translate.Entry, it inventory.Item, k advisory.KEVEntry, r records.CVEEntry) (v advisory.Verdict, fixed string, newer, matched bool) {
	if r.NoRecord || !usable(r.Record) {
		for _, n := range e.AdvisoryNames {
			if !na(n.Product) && !na(n.Vendor) && same(n.Vendor, k.Vendor) && same(n.Product, k.Product) {
				return advisory.Unknown, "", false, true
			}
		}
		return "", "", false, false
	}
	return recordVerdict(e, it, r.Record, false)
}

// settle lets the entry's known fix for this CVE decide a verdict the record left Unknown.
func settle(e translate.Entry, cve string, it inventory.Item) func(advisory.Verdict, string, bool, bool) (advisory.Verdict, string, bool, bool) {
	return func(v advisory.Verdict, fixed string, newer, matched bool) (advisory.Verdict, string, bool, bool) {
		if !matched || v != advisory.Unknown {
			return v, fixed, newer, matched
		}
		for _, k := range e.KnownFixes {
			if k.CVE != cve {
				continue
			}
			p := advisory.Product{Versions: []advisory.Range{{Version: "0", LessThan: k.Fixed, Status: "affected"}}}
			if kv, kf := p.Evaluate(InstalledVersion(it)); kv != advisory.Unknown {
				return kv, kf, false, true
			}
		}
		return v, fixed, newer, matched
	}
}

// usable: the record names at least one product that is not n/a.
func usable(r advisory.CVERecord) bool {
	for _, p := range r.Products {
		if !na(p.Name) {
			return true
		}
	}
	return false
}

// recordProducts finds the record's products the entry names: the CNA's first (an n/a CNA vendor
// repaired by an ADP product of the same name: probe finding 9, Question 7), the ADP's when no CNA
// product matches. An n/a product never matches.
func recordProducts(e translate.Entry, r advisory.CVERecord) []advisory.Product {
	var cna, adp []advisory.Product
	for _, p := range r.Products {
		if na(p.Name) {
			continue // an n/a product never matches
		}
		if p.Container == "adp" {
			adp = append(adp, p)
		} else {
			cna = append(cna, p)
		}
	}
	var matched []advisory.Product
	for _, p := range cna {
		if entryNames(e, p.Vendor, p.Name) || (na(p.Vendor) && repairedBy(e, p, adp)) {
			matched = append(matched, p)
		}
	}
	if len(matched) == 0 {
		for _, p := range adp {
			if entryNames(e, p.Vendor, p.Name) {
				matched = append(matched, p)
			}
		}
	}
	return matched
}

// recordVerdict is the installed version against the products of a record the entry names: the
// rules Programs and Records share (Programs keeps its KEV fallback). matched is false when the
// record names none of the entry's products, or there is no record. newer, read only with an
// Unknown verdict, is true when every product that read Unknown did so because the version is
// newer than every range its default of affected meets.
func recordVerdict(e translate.Entry, it inventory.Item, r advisory.CVERecord, noRecord bool) (v advisory.Verdict, fixed string, newer, matched bool) {
	if noRecord {
		return "", "", false, false
	}
	products := recordProducts(e, r)
	if len(products) == 0 {
		return "", "", false, false
	}
	installed := InstalledVersion(it)
	v, newer = advisory.NotAffected, true
	for _, p := range products {
		pv, f := p.Evaluate(installed)
		switch {
		case pv == advisory.Affected && v != advisory.Affected:
			v, fixed = advisory.Affected, f
		case pv == advisory.Unknown && v == advisory.NotAffected:
			v = advisory.Unknown
		}
		if pv == advisory.Unknown && !p.NewerThanListed(installed) {
			newer = false
		}
	}
	return v, fixed, newer, true
}

// notComparable is the "check your version" advice, naming why (testing the testers: a version
// newer than every listed range is not one that failed to compare).
func notComparable(name string, newer bool) string {
	if newer {
		return "Check your version of " + name + ": it is newer than every version the advisory lists, and the advisory calls unlisted versions affected"
	}
	return "Check your version of " + name + ": the advisory's version range could not be compared"
}

// entryNames: one of the entry's advisory names is this vendor and product. An n/a vendor matches
// only an entry name whose vendor is also n/a; an n/a product never matches.
func entryNames(e translate.Entry, vendor, product string) bool {
	for _, n := range e.AdvisoryNames {
		if na(n.Product) || !same(n.Product, product) {
			continue
		}
		if same(n.Vendor, vendor) {
			return true
		}
	}
	return false
}

// repairedBy: an ADP product names a vendor and the same product as this n/a-vendor CNA product,
// and the entry names that vendor and product. The CNA product then decides.
func repairedBy(e translate.Entry, cnaProduct advisory.Product, adp []advisory.Product) bool {
	for _, p := range adp {
		if !na(p.Vendor) && same(p.Name, cnaProduct.Name) && entryNames(e, p.Vendor, cnaProduct.Name) {
			return true
		}
	}
	return false
}

func programFinding(e translate.Entry, it inventory.Item, k advisory.KEVEntry, v advisory.Verdict, fixed string, newer bool) findings.Finding {
	f := findings.Finding{Advisory: k.CVE, Item: "program:" + e.Key, Reader: "programs", Product: it.Name, Installed: InstalledVersion(it),
		Tier: findings.Urgent, What: "Actively exploited: " + firstNonEmpty(k.Name, k.CVE),
		Links:  []string{"https://www.cve.org/CVERecord?id=" + k.CVE, "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"},
		Inputs: []string{"kev", "kev-records", "translations"}} // found through the list: it clears only while a list loads
	if it.Kind == inventory.KindStoreApp {
		f.Reader = "store_apps"
	}
	switch {
	case v == advisory.Affected && fixed != "":
		f.Reason, f.Fixed, f.Do = findings.ReasonExploitedAffected, fixed, "Update "+it.Name+" to "+fixed+" or later"
	case v == advisory.Affected:
		f.Reason, f.Do = findings.ReasonExploitedAffected, "Update "+it.Name+": the advisory names no fixed version"
	default:
		f.Reason, f.Do = findings.ReasonExploitedUnknown, notComparable(it.Name, newer)
	}
	if k.RequiredAction != "" {
		f.Do += ". " + k.RequiredAction
	}
	return f
}

func na(s string) bool { return strings.EqualFold(strings.TrimSpace(s), "n/a") }

// same compares names lower-cased with runs of spaces collapsed.
func same(a, b string) bool {
	return strings.Join(strings.Fields(strings.ToLower(a)), " ") == strings.Join(strings.Fields(strings.ToLower(b)), " ")
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}
