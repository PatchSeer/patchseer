package match

import (
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/patchseer/patchseer/internal/advisory"
	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/records"
	"github.com/patchseer/patchseer/internal/sources"
	"github.com/patchseer/patchseer/internal/version"
)

// RepoInput is one gated GitHub repo for the matcher: its gate, its stored advisory list, and
// whether that list is within records.RepoStaleAfter (the runner computes Fresh).
type RepoInput struct {
	Gate   sources.Gate
	Stored records.RepoAdvisories
	Fresh  bool
}

// comparedOrder is the kinds that carry the product's own version, in the order a gate's hits are
// judged: a registry program first (the name people know), then a Store app, a bundled component
// (Docker Desktop's engine, milestone 3d), a winget package, a package, Claude Code.
var comparedOrder = map[inventory.Kind]int{
	inventory.KindProgram: 0, inventory.KindStoreApp: 1, inventory.KindComponent: 2,
	inventory.KindWingetPackage: 3, inventory.KindPackage: 4, inventory.KindClaudeCode: 5,
}

// fixedToken is the first version a patched_versions text names (Git's .windows.N tail included).
var fixedToken = regexp.MustCompile(`v?[0-9]+(\.[0-9]+)*(\.windows\.[0-9]+)?`)

// GitHub matches the named repos' stored advisories against the installed items their gates name
// (spec §6.1), one coverage per repo, in repo-name order. A version_unknown gate is counted and
// never compared (Question 36). Vulnerabilities of editor-plugin ecosystems, and of packages a gate's
// advisory_packages does not list (Question 37), are counted in notGated, never matched to the wrong
// product. An item in a range is "affects you" (urgent when KEV lists the CVE); a range that cannot
// be compared is "possibly" (urgent "check your version" when KEV lists it). A range with no upper
// bound also weighs patched_versions: at or past the applicable fix is not affected, and a version
// between two patched lines is "possibly". Nothing is guessed.
func GitHub(repos map[string]RepoInput, items []inventory.Item, byReader map[string][]inventory.Item, failed map[string]bool, kev map[string]bool) (found []findings.Finding, covs []Coverage, notGated int) {
	names := make([]string, 0, len(repos))
	for n := range repos {
		names = append(names, n)
	}
	sort.Strings(names)
	withHits := map[string]bool{} // repositories with a key whose gate has hits and compares versions
	for _, repo := range names {
		in := repos[repo]
		cov := Coverage{Area: AreaPrograms, Status: StatusNotPresent}
		if slices.Contains(in.Gate.Readers, "claude_code") || slices.Contains(in.Gate.Readers, "mcp_servers") {
			cov.Area = AreaAITooling
		}
		hits, undecided := sources.GateItems(in.Gate, items, byReader, failed)
		if len(hits) > 0 {
			cov.Status = StatusChecked
		}
		if undecided {
			cov.Cause("gate_undecided")
		}
		if len(hits) == 0 {
			covs = append(covs, cov)
			continue
		}
		// Items that carry the product's own version are compared. A reader's other items (an MCP
		// server, a VS Code extension) do not carry it: they give one "version unknown" item per
		// advisory, and only when nothing else in the gate names the product.
		var compared []inventory.Item
		readerOnly := map[string]bool{}
		for _, h := range hits {
			if _, ok := comparedOrder[h.Kind]; ok {
				compared = append(compared, h)
				continue
			}
			readerOnly[readerOf(h)] = true
		}
		// A gate's hits are one product (Git as a winget package and a registry program): judged
		// together, one finding per advisory, keyed to the name people know first (3c minor M7).
		sort.SliceStable(compared, func(i, j int) bool { return comparedOrder[compared[i].Kind] < comparedOrder[compared[j].Kind] })
		if in.Gate.VersionUnknown {
			cov.Cause("version_line_unknown")
		} else {
			withHits[sources.RepoOf(repo)] = true
			if !in.Fresh {
				cov.Cause("github_repo_stale") // the stored copy is still matched
			}
		}
		for _, a := range in.Stored.Advisories {
			if a.Withdrawn {
				continue
			}
			cov.Examined++
			if in.Gate.VersionUnknown {
				continue
			}
			var gated []advisory.GHSAVuln
			for _, v := range a.Vulns {
				if accepts(in.Gate, v) {
					gated = append(gated, v)
				}
			}
			if len(gated) == 0 {
				continue
			}
			// The first hit that is affected decides the finding; else the first that cannot be
			// compared gives a "possibly"; else there is none.
			var decided *findings.Finding
			for _, h := range compared {
				f, ok := githubFinding(repo, a, gated, h, kev)
				if !ok {
					continue
				}
				affected := f.Reason == findings.ReasonAffected || f.Reason == findings.ReasonExploitedAffected
				if decided == nil || affected && decided.Reason != f.Reason {
					decided = &f
					decided.Places = findings.Places{}
				}
				if decided.Reason == f.Reason { // every install it speaks of, for a set-aside and an acknowledgement
					decided.Places.Add(f.Installed, f.Fixed)
				}
			}
			if decided != nil {
				found = append(found, *decided)
			}
			if len(compared) == 0 {
				readers := make([]string, 0, len(readerOnly))
				for r := range readerOnly {
					readers = append(readers, r)
				}
				sort.Strings(readers)
				for _, r := range readers {
					found = append(found, githubReaderFinding(repo, a, r))
				}
			}
		}
		covs = append(covs, cov)
	}
	// notGated, per repository (3d minor M5): a labelled key shares its repository's list, so each
	// advisory is walked once per key; a vulnerability is not gated only when no key of the
	// repository accepts it, and it is counted once.
	keys := map[string][]string{}
	for _, n := range names {
		keys[sources.RepoOf(n)] = append(keys[sources.RepoOf(n)], n)
	}
	for r, ks := range keys {
		if !withHits[r] {
			continue
		}
		for _, a := range repos[ks[0]].Stored.Advisories {
			if a.Withdrawn {
				continue
			}
			for _, v := range a.Vulns {
				if !slices.ContainsFunc(ks, func(k string) bool { return accepts(repos[k].Gate, v) }) {
					notGated++
				}
			}
		}
	}
	return found, covs, notGated
}

// accepts: the gate matches this vulnerability to its product. Editor-plugin ecosystems never are,
// nor a package its advisory_packages does not list (Question 37).
func accepts(g sources.Gate, v advisory.GHSAVuln) bool {
	if v.Ecosystem == "vscode" || v.Ecosystem == "jetbrains" {
		return false
	}
	return len(g.AdvisoryPackages) == 0 || slices.ContainsFunc(g.AdvisoryPackages, func(p string) bool { return strings.EqualFold(p, v.Package) })
}

// githubFinding judges one installed item against an advisory's gated vulnerabilities: inside any
// range decides, then a range that cannot be compared; outside every range is no finding.
// An open-ended range (no upper bound) is not the whole decision: patched_versions names the
// fixed releases, and an install at or past the applicable one is not affected (2026-11-19).
func githubFinding(repo string, a advisory.GHSA, gated []advisory.GHSAVuln, h inventory.Item, kev map[string]bool) (findings.Finding, bool) {
	affected, unknown, fixed := false, false, ""
	for _, v := range gated {
		inst := InstalledVersion(h)
		in, ok := version.Satisfies(inst, v.Range)
		switch {
		case !ok:
			unknown = true
			continue
		case !in:
			continue
		}
		if version.OpenEndedMatch(inst, v.Range) {
			switch verdict, fix := version.PatchedVerdict(inst, v.Patched); verdict {
			case version.PatchClear:
				continue
			case version.PatchUnknown:
				unknown = true
				continue
			default:
				if !affected {
					affected, fixed = true, fix
				}
				continue
			}
		}
		if !affected {
			affected, fixed = true, fixedToken.FindString(v.Patched)
		}
	}
	if !affected && !unknown {
		return findings.Finding{}, false
	}
	f := githubBase(repo, a)
	f.Item, f.Reader, f.Product, f.Installed = itemKey(h), readerOf(h), h.Name, InstalledVersion(h)
	exploited := a.CVE != "" && kev[a.CVE]
	switch {
	case affected && exploited:
		f.Tier, f.Reason = findings.Urgent, findings.ReasonExploitedAffected
	case affected:
		f.Tier, f.Reason = findings.AffectsYou, findings.ReasonAffected
	case exploited:
		f.Tier, f.Reason = findings.Urgent, findings.ReasonExploitedUnknown
	default:
		f.Tier, f.Reason = findings.Possibly, findings.ReasonNotComparable
	}
	switch {
	case affected && fixed != "":
		f.Fixed, f.Do = fixed, "Update "+h.Name+" to "+fixed+" or later"
	case affected:
		f.Do = "Update " + h.Name + ": the advisory names no fixed version"
	default:
		f.Do = "Check your version of " + h.Name + ": the advisory's version range could not be compared"
	}
	if exploited {
		f.Inputs = append(f.Inputs, "kev") // the exploited tier came from KEV (Task 17's known-exploited set)
	}
	return f, true
}

// githubReaderFinding is the one "version unknown" item an advisory gives for a reader whose items
// do not carry the product's version (an MCP server's SDK).
func githubReaderFinding(repo string, a advisory.GHSA, reader string) findings.Finding {
	f := githubBase(repo, a)
	f.Item, f.Reader, f.Product = "reader:"+reader, reader, sources.RepoOf(repo)
	f.Tier, f.Reason = findings.Possibly, findings.ReasonVersionUnknown
	f.Do = "Check which version of " + sources.RepoOf(repo) + " your " + reader + " items use: it could not be read"
	return f
}

// githubBase is a finding's advisory part. repo may be a labelled gate key: the input it names is
// the repository's (gh-advisories:<owner>/<repo>), whose availability the runner records.
func githubBase(repo string, a advisory.GHSA) findings.Finding {
	f := findings.Finding{Advisory: a.ID, What: "GitHub advisory " + a.ID, Inputs: []string{"gh-advisories:" + sources.RepoOf(repo)}}
	if a.CVE != "" {
		f.Advisory, f.Aliases = a.CVE, []string{a.ID}
	}
	if a.Summary != "" {
		f.What += ": " + a.Summary
	}
	if a.URL != "" {
		f.Links = append(f.Links, a.URL)
	}
	f.Links = append(f.Links, "https://github.com/advisories/"+a.ID)
	return f
}
