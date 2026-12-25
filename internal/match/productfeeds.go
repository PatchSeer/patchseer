package match

import (
	"regexp"

	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/sources"
	"github.com/patchseer/patchseer/internal/textsafe"
)

var cveKey = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// ProductFeeds turns the new items of a gated product feed with a finding rule (sources.json,
// Question 38) into "possibly" notices for the installed product (spec §6.4): a product's own
// security feed names no versions this program can compare. The rules are keyed by source, in
// data, never by product name in code. A source not examined this run gives nothing: its items are
// incremental, so they wait for the next run.
func ProductFeeds(outs []sources.Outcome, items []inventory.Item, byReader map[string][]inventory.Item, failed map[string]bool) ([]findings.Finding, Coverage) {
	cov := Coverage{Area: AreaPrograms, Status: StatusNotPresent}
	var out []findings.Finding
	for _, o := range outs {
		s := o.Source
		if s.Finding == nil || s.WhenInstalled == nil {
			continue
		}
		hits, undecided := sources.GateItems(*s.WhenInstalled, items, byReader, failed)
		if undecided {
			cov.Cause("gate_undecided")
		}
		if len(hits) == 0 {
			continue
		}
		if cov.Status == StatusNotPresent {
			cov.Status = StatusChecked
		}
		if !o.Health.State.Examined() {
			// Its notices arrive next run, but this run did not read it: never "checked" (Question 55).
			cov.Cause("product_feed_unavailable")
			continue
		}
		key, err := regexp.Compile(s.Finding.KeyPattern) // validated when the list loaded
		if err != nil {
			continue
		}
		var needs *regexp.Regexp
		if s.Finding.NeedsPattern != "" {
			if needs, err = regexp.Compile(s.Finding.NeedsPattern); err != nil {
				continue
			}
		}
		for _, it := range o.New {
			cov.Examined++
			if needs != nil && !needs.MatchString(it.Title) && !needs.MatchString(it.Summary) {
				continue
			}
			k := key.FindString(it.Title)
			if k == "" {
				k = it.ID
			}
			adv := k
			if !cveKey.MatchString(k) {
				adv = s.ID + ":" + k
			}
			if r := []rune(adv); len(r) > 200 {
				adv = string(r[:200])
			}
			for _, h := range hits {
				// Keyed apart from exact findings ("notice:"): the feed re-presents its newest posts every
				// run (the cursor's overlap), so a notice merged into an urgent record would hold it open
				// after the product is fixed (final review I1).
				f := findings.Finding{Advisory: adv, Item: "notice:" + itemKey(h), Reader: readerOf(h), Tier: findings.Possibly, Reason: findings.ReasonProductNotice,
					Product: h.Name, Installed: InstalledVersion(h), What: s.Name + ": " + it.Title,
					Do: "Read the notice and check your version of " + h.Name, Inputs: []string{s.ID}}
				if _, ok := textsafe.Link(it.Link); ok {
					f.Links = []string{it.Link}
				}
				out = append(out, f)
			}
		}
	}
	return out, cov
}
