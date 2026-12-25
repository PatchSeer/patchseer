package match

import (
	"sort"
	"strconv"
	"strings"

	"github.com/patchseer/patchseer/internal/advisory"
	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/sources"
	"github.com/patchseer/patchseer/internal/version"
)

// Node matches the installed Node.js (through the node-security-wg gate) against the security
// working group's index (spec §6.1). Affected means inside an entry's vulnerable range and outside
// its patched one (probe finding 9: 24.18.1 is listed under 24.x and patched by ^24.18.1). A range
// that cannot be compared is "possibly", never dropped; KEV makes either urgent.
func Node(index []advisory.NodeVuln, gate sources.Gate, items []inventory.Item, byReader map[string][]inventory.Item, failed map[string]bool, kev map[string]bool) ([]findings.Finding, Coverage) {
	cov := Coverage{Area: AreaPrograms, Status: StatusNotPresent}
	hits, undecided := sources.GateItems(gate, items, byReader, failed)
	if len(hits) > 0 {
		cov.Status = StatusChecked
	}
	if undecided {
		cov.Cause("gate_undecided")
	}
	if len(hits) == 0 {
		return nil, cov
	}
	var out []findings.Finding
	for _, e := range index {
		cov.Examined++
		for _, h := range hits {
			v := InstalledVersion(h)
			vuln, ok1 := version.Satisfies(v, e.Vulnerable)
			if ok1 && !vuln {
				continue // outside a readable vulnerable range, whatever the patched range says (3c M1)
			}
			if ok1 && strings.TrimSpace(e.Patched) == "" {
				out = append(out, nodeFinding(e, h, true, "", kev)) // nothing patched yet: affected, no fix
				continue
			}
			patched, ok2 := version.Satisfies(v, e.Patched)
			if ok1 && ok2 && patched {
				continue
			}
			out = append(out, nodeFinding(e, h, ok1 && ok2, version.LowerBound(v, e.Patched), kev))
		}
	}
	return out, cov
}

func nodeFinding(e advisory.NodeVuln, h inventory.Item, comparable bool, fixed string, kev map[string]bool) findings.Finding {
	f := findings.Finding{Advisory: "node-security-wg:" + e.Key, Item: itemKey(h), Reader: readerOf(h), Product: h.Name, Installed: InstalledVersion(h),
		Links: []string{"https://nodejs.org/en/blog/vulnerability"}, Inputs: []string{"node-security-wg"}}
	if cves := sortedCVEs(e.CVEs); len(cves) > 0 {
		f.Advisory, f.Aliases = cves[0], cves[1:]
	}
	if e.Ref != "" {
		f.Links = []string{e.Ref}
	}
	f.What = "Node.js security advisory " + f.Advisory
	if e.Severity != "" {
		f.What += " (" + e.Severity + ")"
	}
	exploited := false
	for _, c := range e.CVEs {
		exploited = exploited || kev[c]
	}
	switch {
	case comparable && exploited:
		f.Tier, f.Reason = findings.Urgent, findings.ReasonExploitedAffected
	case comparable:
		f.Tier, f.Reason = findings.AffectsYou, findings.ReasonAffected
	case exploited:
		f.Tier, f.Reason = findings.Urgent, findings.ReasonExploitedUnknown
	default:
		f.Tier, f.Reason = findings.Possibly, findings.ReasonNotComparable
	}
	switch {
	case comparable && fixed != "":
		f.Fixed, f.Do = fixed, "Update "+h.Name+" to "+fixed+" or later"
	case comparable:
		f.Do = "Update " + h.Name + ": the advisory names no fixed version"
	default:
		f.Do = "Check your version of " + h.Name + ": the advisory's version range could not be compared"
	}
	if exploited {
		f.Inputs = append(f.Inputs, "kev")
	}
	return f
}

// sortedCVEs orders CVE IDs by year, then number (CVE-2026-9999 before CVE-2026-10000).
func sortedCVEs(ids []string) []string {
	out := append([]string(nil), ids...)
	num := func(id string) (int, int) {
		p := strings.Split(id, "-")
		if len(p) != 3 {
			return 0, 0
		}
		y, _ := strconv.Atoi(p[1])
		n, _ := strconv.Atoi(p[2])
		return y, n
	}
	sort.SliceStable(out, func(i, j int) bool {
		yi, ni := num(out[i])
		yj, nj := num(out[j])
		return yi < yj || (yi == yj && ni < nj)
	})
	return out
}
