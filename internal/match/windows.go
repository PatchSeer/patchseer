package match

import (
	"regexp"
	"sort"
	"strconv"

	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/records"
)

var windowsVersion = regexp.MustCompile(`^(\d+)\.(\d+)$`)

// Windows matches the Windows item against the stored MSRC documents (spec §6.1): affected means
// the installed revision is below the fixed one on the same build. Build 26100 is both Windows 11
// 24H2 and Server 2025 (probe finding 2), so the family decides, and the architecture where fixes
// differ. A fix exploited by the document's own word or by KEV is urgent; otherwise it affects
// you. When the family or architecture is unknown and the candidate fixes disagree about the
// installed revision, it is "possibly" (not comparable).
func Windows(items []inventory.Item, docs map[string]records.MSRCEntry, kev map[string]bool) ([]findings.Finding, Coverage) {
	cov := Coverage{Area: AreaWindows, Status: StatusNotPresent}
	var w *inventory.Item
	for i := range items {
		if items[i].Kind == inventory.KindWindows {
			w = &items[i]
			break
		}
	}
	if w == nil {
		return nil, cov
	}
	cov.Status = StatusChecked
	pc := pcOf(*w)
	if !pc.ok {
		cov.Cause("windows_version_unreadable")
		return nil, cov
	}
	if len(docs) == 0 {
		cov.Cause("msrc_no_documents")
		return nil, cov
	}
	family, arch := w.Extra["family"], w.Extra["arch"]
	paths := make([]string, 0, len(docs))
	for p := range docs {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	var out []findings.Finding
	cov.Read = map[string]bool{}
	for _, p := range paths {
		if docs[p].Empty { // names no CVE: nothing to match (3b minor m7)
			continue
		}
		if docs[p].Failures >= records.MSRCMaxFailures { // left until Microsoft changes it: a counted note, or one bad file would hold the page for ever
			cov.Limit("msrc_document_given_up")
		}
		if docs[p].Doc.CVE == "" { // it never arrived: nothing was read
			continue
		}
		d := docs[p].Doc
		cov.Examined++
		cands := pc.fixesFor(d)
		noFix := no                                                              // this PC's edition is affected and has no fix
		if len(cands) == 0 || pc.edition.Arch == "" || pc.edition.Family == "" { // else the fix speaks
			noFix = pc.noFixIn(d)
		}
		// Read for this PC (Question 52): nothing left unparsed, or a parsed fix for this build.
		// Unparsed counts every Windows edition the document names, so "whole" alone would hold a
		// fixed PC on a document's unrelated editions (the 3e plan review's C1).
		if d.Unparsed == 0 || len(cands) > 0 || noFix == yes {
			cov.Read[d.CVE] = true
		}
		// The same split for the area (the 3e plan's a61b5df, 2026-10-27): editions left unparsed beside
		// a parsed fix for this build are, when this PC's family and architecture are known, other
		// editions' entries: a counted note. With no fix for this build, this PC's edition may be among
		// them: a real gap, unless the document names this PC's edition without a fix.
		switch {
		case noFix == yes:
		case d.Unparsed > 0 && len(cands) == 0:
			cov.Cause("msrc_unparsed_products")
		case d.Unparsed > 0:
			cov.Limit("msrc_other_editions_unparsed")
		}
		for range d.Apps { // Windows-named apps (Defender, the Security App): not compared with the build
			cov.Limit("msrc_windows_app_not_compared")
		}
		noFixCard := func() {
			f := findings.Finding{Advisory: d.CVE, Item: "windows", Reader: "windows", Installed: w.Version, Product: pc.name(),
				What: "Windows vulnerability " + d.CVE, Inputs: []string{"msrc-docs"}, Links: []string{"https://msrc.microsoft.com/update-guide/vulnerability/" + d.CVE}}
			if kev[d.CVE] && !d.Exploited {
				f.Inputs = append(f.Inputs, "kev")
			}
			out = append(out, pc.noPatch(f, noFix, d.Exploited || kev[d.CVE], docs[p].Changed))
		}
		if len(cands) == 0 {
			if noFix != no {
				noFixCard()
			}
			continue
		}
		low, high := cands[0], cands[0]
		for _, f := range cands[1:] {
			if f.Revision < low.Revision {
				low = f
			}
			if f.Revision > high.Revision {
				high = f
			}
		}
		f := findings.Finding{Advisory: d.CVE, Item: "windows", Reader: "windows", Installed: w.Version,
			Product: "Windows (" + family + ", " + arch + ")", What: "Windows security fix for " + d.CVE, Inputs: []string{"msrc-docs"}}
		if d.Exploited || kev[d.CVE] {
			f.What = "Actively exploited Windows vulnerability " + d.CVE
		}
		switch {
		case pc.rev >= high.Revision: // at or past every candidate fix: not affected
			if noFix >= maybe { // unless this PC is the other kind, which has none
				noFixCard()
			}
			continue
		case pc.rev < low.Revision: // below every candidate fix (they agree, or it does not matter which applies)
			f.Fixed = strconv.Itoa(low.Build) + "." + strconv.Itoa(low.Revision)
			f.Tier, f.Reason = findings.AffectsYou, findings.ReasonAffected
			if d.Exploited || kev[d.CVE] {
				f.Tier, f.Reason = findings.Urgent, findings.ReasonExploitedAffected
				if !d.Exploited {
					f.Inputs = append(f.Inputs, "kev")
				}
			}
			f.Do = "Install the Windows update that brings build " + f.Fixed + " (Settings, Windows Update)"
		default: // the candidates disagree, and the revision is between them
			f.Tier, f.Reason = findings.Possibly, findings.ReasonNotComparable
			f.Do = "Check Windows Update: this Windows could not be told apart from another edition with the same build"
		}
		if low.KB != "" {
			f.Links = append(f.Links, low.KB)
		}
		f.Links = append(f.Links, "https://msrc.microsoft.com/update-guide/vulnerability/"+d.CVE)
		out = append(out, f)
	}
	if cov.Examined == 0 { // documents are stored, and not one of them could be read against this PC
		cov.Cause("msrc_no_documents")
	}
	return out, cov
}
