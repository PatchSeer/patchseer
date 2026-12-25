package match

import (
	"regexp"
	"strings"

	"github.com/patchseer/patchseer/internal/advisory"
	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/osv"
)

// worktree is a Claude Code worktree's folder inside a project: a second checkout of the same
// project, so its copy of a package is the project's own, not another one.
var worktree = regexp.MustCompile(`(?i)[\\/]\.claude[\\/]worktrees[\\/][^\\/]+`)

// Packages turns OSV's answers into findings for code dependencies, MCP servers and Claude Code
// (spec §6.4): a MAL- record is urgent (malicious); an advisory whose CVE is in KEV is urgent
// (exploited); any other advisory OSV returns for a versioned query affects you (OSV decided the
// version is affected); for a package run without a version each advisory is "possibly: pin a
// version", except MAL- and KEV, which stay urgent (Question 26). A withdrawn advisory is no
// finding; one whose detail could not be read is still a finding, keyed by its ID.
func Packages(plan osv.Plan, res osv.Result, kev map[string]bool, items []inventory.Item) ([]findings.Finding, []Coverage) {
	code := Coverage{Area: AreaCodeDependencies, Status: StatusNotPresent}
	ai := Coverage{Area: AreaAITooling, Status: StatusNotPresent}
	for _, it := range items {
		switch it.Kind {
		case inventory.KindPackage, inventory.KindGoStdlib:
			code.Status = StatusChecked
		case inventory.KindMCPServer, inventory.KindClaudeCode:
			ai.Status = StatusChecked
		}
	}
	areaOf := func(key string) *Coverage {
		if strings.HasPrefix(key, "pkg:") || strings.HasPrefix(key, "go_stdlib:") {
			return &code
		}
		return &ai
	}
	// A package's finding names the reader that found it (lockfiles, python_envs, or mcp_servers
	// for a uvx --with package: final review C1); the first item of a key decides, in the run's
	// reader order. A key two readers share resolves only when every reader of packages was sound
	// (the runner's rule), so the one name kept here never decides alone.
	readerByKey := map[string]string{}
	placesOf := map[string][]string{} // by key and version: each place a public copy was read
	for _, it := range items {
		if it.Kind != inventory.KindPackage {
			continue
		}
		k := osv.ItemKey(it)
		if readerByKey[k] == "" {
			readerByKey[k] = readerOf(it)
		}
		if it.Public {
			kv := k + "\x00" + it.Version
			for _, src := range it.Copies() {
				placesOf[kv] = append(placesOf[kv], it.Version+"|"+worktree.ReplaceAllString(src, ""))
			}
		}
	}
	var out []findings.Finding
	for _, q := range plan.Queries { // in the plan's order: the findings' order is stable
		keys := plan.Items[q]
		if res.NotChecked[q] {
			for _, k := range keys {
				areaOf(k).Cause("osv_not_checked")
			}
			continue
		}
		ids, answered := res.Vulns[q]
		if !answered {
			for _, k := range keys { // asked but neither answered nor marked: never "nothing found"
				areaOf(k).Cause("osv_not_checked")
			}
			continue
		}
		for _, k := range keys {
			areaOf(k).Examined++
		}
		for _, id := range ids {
			detail, haveDetail := res.Details[id]
			if haveDetail && detail.Withdrawn {
				continue
			}
			for _, k := range keys {
				// A detail not read this run (missing, or an older copy: res.DetailsMissing counts
				// both) leaves the area not fully checked; the finding itself is kept.
				if !haveDetail || res.DetailsMissing > 0 {
					areaOf(k).Cause("osv_details_missing")
				}
				f := packageFinding(q, k, id, detail, haveDetail, kev)
				if strings.HasPrefix(k, "pkg:") {
					if r := readerByKey[k]; r != "" {
						f.Reader = r
					}
					f.Places = findings.Places{}
					for _, where := range placesOf[k+"\x00"+q.Version] {
						f.Places.Add(where, f.Fixed)
					}
				}
				out = append(out, f)
			}
		}
	}
	return out, []Coverage{code, ai}
}

func packageFinding(q osv.Query, key, id string, d advisory.OSVVuln, haveDetail bool, kev map[string]bool) findings.Finding {
	f := findings.Finding{Advisory: id, Item: key, Installed: q.Version, What: id,
		Links: []string{"https://osv.dev/vulnerability/" + id}, Inputs: []string{"osv"}}
	ids := []string{id}
	if haveDetail {
		f.Advisory = d.Key()
		f.Aliases = append([]string{d.ID}, d.Aliases...)
		ids = f.Aliases
		if d.Summary != "" {
			f.What = d.Summary
		}
	}
	name := q.Name
	switch {
	case strings.HasPrefix(key, "pkg:"):
		f.Reader, f.Product = "lockfiles", q.Name
	case key == "claude_code":
		f.Reader, f.Product = "claude_code", "Claude Code"
	case key == "go_stdlib:self":
		f.Reader, f.Product = "self_build", "Go standard library (built into PatchSeer)"
		name = f.Product
	case strings.HasPrefix(key, "go_stdlib:installed:"):
		f.Reader, f.Product = "go_install", "Go standard library (installed Go, "+strings.TrimPrefix(key, "go_stdlib:installed:")+")"
		name = f.Product
	default:
		f.Reader, f.Product = "mcp_servers", strings.TrimPrefix(key, "mcp:")+" ("+q.Name+")"
		name = f.Product
	}
	exploited := false
	for _, a := range ids {
		if kev[a] {
			exploited = true
		}
	}
	versioned := q.Version != ""
	f.DetailMissing = !haveDetail
	if haveDetail && versioned {
		f.Fixed = strings.Join(d.FixedFor(q.Ecosystem, q.Name, q.Version), " or ")
	}
	switch {
	case (haveDetail && d.Malicious()) || strings.HasPrefix(id, "MAL-"):
		f.Tier, f.Reason, f.Do = findings.Urgent, findings.ReasonMalicious, "Remove "+name+": OSV lists it as a malicious package"
	case exploited && versioned:
		f.Tier, f.Reason = findings.Urgent, findings.ReasonExploitedAffected
		f.Inputs = append(f.Inputs, "kev")
	case exploited:
		f.Tier, f.Reason = findings.Urgent, findings.ReasonExploitedUnknown
		f.Inputs = append(f.Inputs, "kev")
	case versioned:
		f.Tier, f.Reason = findings.AffectsYou, findings.ReasonAffected
	default:
		f.Tier, f.Reason = findings.Possibly, findings.ReasonVersionUnknown
	}
	if f.Do == "" {
		switch {
		case !versioned:
			f.Do = "Pin a version of " + name + " so it can be checked"
		case f.Fixed != "" && key == "go_stdlib:self":
			f.Do = "Rebuild PatchSeer with Go " + f.Fixed + " or later"
		case f.Fixed != "" && strings.HasPrefix(key, "go_stdlib:installed:"):
			f.Do = "Update Go to " + f.Fixed + " or later"
		case f.Fixed != "":
			f.Do = "Update " + name + " to " + f.Fixed + " or later"
		case f.DetailMissing:
			f.Do = "The advisory's details could not be read, so its fix is not known yet: the next scan tries again"
		default:
			f.Do = "No fixed version is listed yet: see the advisory"
		}
	}
	return f
}
