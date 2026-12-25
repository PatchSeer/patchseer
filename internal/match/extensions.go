package match

import (
	"sort"
	"strings"

	"github.com/patchseer/patchseer/internal/advisory"
	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/inventory"
)

// extensionLists are the malicious-extension lists every browser's extensions are checked against.
var extensionLists = []string{"chrome-mal-ids", "malext-sentry"}

// Extensions checks browser extensions (spec §6.1, §6.4): an ID on a malicious-extension list is
// urgent in every browser; the update-check verdict (the Chrome reader's Chrome-store extensions
// only) is urgent when Google flags malware, a policy violation or unwanted software, and
// "possibly" when the extension is gone from the store without a flag (Question 9). A failure this
// run (an unanswered update-check, a missing list) is a cause and lowers the area, whatever order
// the extensions are read in; an extension whose store gives no verdict by design (unpacked,
// Edge's stores, a channel profile, Brave, another store) is a counted limit that leaves the area
// checked (milestone 3e, Question 63). byReader holds each browser reader's items; lists maps a
// source ID to its IDs (a list the run did not have is absent).
func Extensions(byReader map[string][]inventory.Item, lists map[string]map[string]bool, verdicts map[string]advisory.ExtensionVerdict) ([]findings.Finding, Coverage) {
	cov := Coverage{Area: AreaBrowserExtensions, Status: StatusNotPresent}
	readers := make([]string, 0, len(byReader))
	for r := range byReader {
		readers = append(readers, r)
	}
	sort.Strings(readers)
	var out []findings.Finding
	for _, reader := range readers {
		for _, it := range byReader[reader] {
			if it.Kind != inventory.KindBrowserExt {
				continue
			}
			if cov.Status == StatusNotPresent { // the first extension only: a later one never hides an earlier failure
				cov.Status = StatusChecked
			}
			cov.Examined++
			id := strings.ToLower(it.ID)
			item := "ext:" + reader + ":" + id
			for _, src := range extensionLists {
				if lists[src][id] {
					out = append(out, findings.Finding{Advisory: src + ":" + id, Item: item, Reader: reader, Product: it.Name, Installed: it.Version,
						Tier: findings.Urgent, Reason: findings.ReasonMalicious, What: "Browser extension listed as malicious (" + src + ")",
						Do: "Remove the extension " + it.Name + " from " + reader, Inputs: []string{src}})
				}
			}
			switch store := it.Extra["store"]; {
			case store == "unpacked":
				cov.Limit("unpacked_no_store_verdict")
			case strings.HasPrefix(reader, "edge") && store == "edge_addons": // a channel profile too (3d minor M4)
				cov.Limit("edge_store_lists_only")
			case reader == "chrome" && store == "chrome_web_store":
				v, ok := verdicts[id]
				if !ok {
					cov.Cause("update_check_not_answered")
					continue
				}
				f := findings.Finding{Advisory: "update-check:" + id, Item: item, Reader: reader, Product: it.Name, Installed: it.Version,
					Inputs: []string{"update-check"}}
				switch {
				case v.Malware || v.PolicyViolation || v.PotentiallyUnwanted:
					f.Tier, f.Reason = findings.Urgent, findings.ReasonMalicious
					f.What, f.Do = "The Chrome Web Store flags this extension", "Remove the extension "+it.Name+" from chrome"
				case v.AppStatus == "error-unknownApplication":
					f.Tier, f.Reason = findings.Possibly, findings.ReasonRemovedFromStore
					f.What, f.Do = "No longer in the Chrome Web Store", "Check whether you still need "+it.Name+": it was removed from the Chrome Web Store"
				default:
					continue
				}
				out = append(out, f)
			// Milestone 3d: a channel profile's extensions are checked by the lists only (spec §2.3:
			// only stable Chrome's IDs go to the update-check); Brave's and other-store extensions
			// say why they have no store verdict (3b minor m9).
			case store == "chrome_web_store" && (strings.HasPrefix(reader, "chrome_") || strings.HasPrefix(reader, "edge_") || strings.HasPrefix(reader, "brave_")):
				cov.Limit("channel_lists_only")
			case reader == "brave" && store == "chrome_web_store":
				cov.Limit("brave_lists_only")
			case reader == "edge" && store == "chrome_web_store": // Edge's update-check gives no verdict (spec §6.1)
				cov.Limit("edge_chrome_store_lists_only")
			case store == "other":
				cov.Limit("other_store_lists_only")
			}
		}
	}
	if cov.Status != StatusNotPresent {
		for _, src := range extensionLists {
			if _, ok := lists[src]; !ok {
				cov.Cause("extension_list_missing")
			}
		}
	}
	return out, cov
}

// VSCode checks VS Code extensions against the Marketplace's RemovedPackages list (Questions 11,
// 27): a malicious removal is urgent, any other removal affects you ("uninstall it"). IDs compare
// lower-cased. An empty list means it was not read (it held 2207 rows on 2026-10-15).
func VSCode(items []inventory.Item, removed []advisory.RemovedExtension) ([]findings.Finding, Coverage) {
	cov := Coverage{Area: AreaVSCodeExtensions, Status: StatusNotPresent}
	byID := map[string]advisory.RemovedExtension{}
	for _, r := range removed {
		id := strings.ToLower(r.ID)
		if prev, ok := byID[id]; !ok || (r.Malicious && !prev.Malicious) {
			byID[id] = r
		}
	}
	var out []findings.Finding
	for _, it := range items {
		if it.Kind != inventory.KindVSCodeExt {
			continue
		}
		cov.Status = StatusChecked
		cov.Examined++
		id := strings.ToLower(it.ID)
		r, ok := byID[id]
		if !ok {
			continue
		}
		f := findings.Finding{Advisory: "vsmarketplace-removed:" + id, Item: "vscode:" + id, Reader: "vscode", Product: it.ID, Installed: it.Version,
			What: "VS Code extension removed from the Marketplace (" + r.Type + ")", Inputs: []string{"vsmarketplace-removed"}}
		if r.Malicious {
			f.Tier, f.Reason, f.Do = findings.Urgent, findings.ReasonMalicious, "Uninstall "+it.ID+": the Marketplace removed it as "+r.Type
		} else {
			f.Tier, f.Reason, f.Do = findings.AffectsYou, findings.ReasonRemovedFromMarketplace, "Removed from the Marketplace ("+r.Type+"): uninstall it"
		}
		out = append(out, f)
	}
	if cov.Status != StatusNotPresent && len(removed) == 0 {
		cov.Cause("removed_list_empty")
	}
	return out, cov
}
