package match

import (
	"slices"

	"github.com/patchseer/patchseer/internal/advisory"
	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/translate"
	"github.com/patchseer/patchseer/internal/version"
)

// fixRelease is one release's fix: its version, its CVEs and which of them are exploited.
type fixRelease struct {
	fixed      string
	cves, wild []string
}

// Browsers matches Chrome and Brave with Chrome Releases (Brave through its Chromium base) and Edge
// with its own security notes (spec §6.1; MSRC does not cover Chromium CVEs). Each CVE of a release
// whose fix is above the installed version is a finding: urgent when the release says "in the wild"
// for it or KEV lists it, else it affects you. A version that cannot be compared with a fix is
// "possibly" for that release's CVEs. A Brave version not on Brave's page is "possibly: update
// Brave", plus urgent "check your version" for every in-the-wild CVE Chrome Releases lists (spec
// §6.4: exploited, product installed, version unknown).
// stableBrowsers are the normalised names Browsers compares; channelBrowsers are the channel
// installs' own program names (each a separate install that says its channel).
var (
	stableBrowsers  = map[string]bool{"google chrome": true, "microsoft edge": true, "microsoft edge webview2 runtime": true, "brave": true}
	channelBrowsers = map[string]bool{"google chrome beta": true, "google chrome dev": true, "google chrome canary": true,
		"microsoft edge beta": true, "microsoft edge dev": true, "microsoft edge canary": true, "brave beta": true, "brave nightly": true}
)

func Browsers(items []inventory.Item, chrome []advisory.ChromeRelease, edge []advisory.EdgeRelease, brave []advisory.BraveRelease, kev map[string]bool) ([]findings.Finding, Coverage) {
	cov := Coverage{Area: AreaBrowsers, Status: StatusNotPresent}
	chromeFixes := make([]fixRelease, 0, len(chrome))
	for _, r := range chrome {
		chromeFixes = append(chromeFixes, fixRelease{r.Fixed, r.CVEs, r.InTheWild})
	}
	edgeFixes := make([]fixRelease, 0, len(edge))
	for _, r := range edge {
		edgeFixes = append(edgeFixes, fixRelease{r.Version, r.CVEs, r.InTheWild})
	}
	var out []findings.Finding
	for _, it := range items {
		if it.Kind != inventory.KindProgram {
			continue
		}
		key := "program:" + translate.Key(it.Name, it.Publisher)
		n := translate.Normalize(it.Name)
		// A channel install (Beta, Dev, Canary, Nightly, or the stable install on Extended Stable)
		// has its own fix line: counted, never compared with the stable one (Review Focus 5).
		if channelBrowsers[n] || (stableBrowsers[n] && it.Extra["channel"] != "" && it.Extra["channel"] != "stable") {
			cov.Status = StatusChecked
			cov.Cause("browser_channel_not_stable")
			continue
		}
		switch n {
		case "google chrome":
			cov.Status = StatusChecked
			if len(chrome) == 0 {
				cov.Cause("chrome_releases_empty")
				continue
			}
			out = append(out, compareReleases(it, key, it.Version, chromeFixes, kev, []string{"chrome-releases-stable"}, &cov)...)
		case "microsoft edge", "microsoft edge webview2 runtime": // WebView2 carries Edge's version (probe finding 12)
			cov.Status = StatusChecked
			if len(edge) == 0 {
				cov.Cause("edge_notes_empty")
				continue
			}
			out = append(out, compareReleases(it, key, it.Version, edgeFixes, kev, []string{"edge-relnotes-security"}, &cov)...)
		case "brave":
			cov.Status = StatusChecked
			switch {
			case len(brave) == 0:
				cov.Cause("brave_notes_empty")
				continue
			case len(chrome) == 0:
				cov.Cause("chrome_releases_empty")
				continue
			}
			inputs := []string{"brave-latest", "chrome-releases-stable"}
			own, ok := advisory.BraveVersion(it.Version)
			if !ok {
				cov.Cause("browser_version_unreadable")
			}
			chromium, mapped := advisory.BraveChromium(brave, own)
			if ok && mapped {
				out = append(out, compareReleases(it, key, chromium, chromeFixes, kev, inputs, &cov)...)
				continue
			}
			out = append(out, unmappedBrave(it, key, chrome, inputs)...)
		}
	}
	return out, cov
}

// BrowserFixVersions is each installed Chrome, Brave, Edge and WebView2 by finding item key, with the
// version a stored browser fix compares against: Chrome's own, Brave's Chromium through its release
// notes ("" when Brave's is not known), Edge's and WebView2's own (they carry Edge's version).
// Chrome Releases keeps only its newest posts and Edge's notes can drop a section, so the runner
// clears such an urgent item only against this (second review C1; milestone 3e, 3b second review M4).
func BrowserFixVersions(items []inventory.Item, brave []advisory.BraveRelease) map[string]string {
	out := map[string]string{}
	for _, it := range items {
		if it.Kind != inventory.KindProgram {
			continue
		}
		key := "program:" + translate.Key(it.Name, it.Publisher)
		switch translate.Normalize(it.Name) {
		case "google chrome", "microsoft edge", "microsoft edge webview2 runtime":
			out[key] = it.Version
		case "brave":
			out[key] = ""
			if own, ok := advisory.BraveVersion(it.Version); ok {
				if chromium, mapped := advisory.BraveChromium(brave, own); mapped {
					out[key] = chromium
				}
			}
		}
	}
	return out
}

// compareReleases makes one finding per CVE fixed above the installed version, with the lowest
// such fix (a CVE re-listed by several releases is one finding).
func compareReleases(it inventory.Item, key, installed string, rs []fixRelease, kev map[string]bool, inputs []string, cov *Coverage) []findings.Finding {
	byCVE := map[string]*findings.Finding{}
	var order []string
	for _, r := range rs {
		cov.Examined++
		cmp, ok := version.Dotted(installed, r.fixed)
		if !ok {
			cov.Cause("browser_version_unreadable")
		}
		if ok && cmp >= 0 {
			continue
		}
		for _, cve := range r.cves {
			tier, reason := findings.AffectsYou, findings.ReasonAffected
			exploited := slices.Contains(r.wild, cve)
			usedKEV := false
			switch {
			case !ok:
				tier, reason = findings.Possibly, findings.ReasonNotComparable
			case exploited || kev[cve]:
				tier, reason = findings.Urgent, findings.ReasonExploitedAffected
				usedKEV = !exploited
			}
			f, seen := byCVE[cve]
			if !seen {
				order = append(order, cve)
				f = &findings.Finding{Advisory: cve, Item: key, Reader: "programs", Product: it.Name, Installed: it.Version,
					Tier: tier, Reason: reason, Links: []string{"https://www.cve.org/CVERecord?id=" + cve},
					Inputs: slices.Clone(inputs)}
				if ok {
					f.Fixed = r.fixed
				}
				byCVE[cve] = f
			} else {
				if tier < f.Tier {
					f.Tier, f.Reason = tier, reason
				}
				if ok && (f.Fixed == "" || lowerFix(r.fixed, f.Fixed)) {
					f.Fixed = r.fixed
				}
			}
			if usedKEV && !slices.Contains(f.Inputs, "kev") {
				f.Inputs = append(f.Inputs, "kev")
			}
		}
	}
	out := make([]findings.Finding, 0, len(order))
	for _, cve := range order {
		f := byCVE[cve]
		switch {
		case f.Tier == findings.Urgent:
			f.What = "Actively exploited in " + it.Name + ": " + cve
		default:
			f.What = it.Name + " security fix for " + cve
		}
		if f.Fixed != "" {
			f.Do = "Update " + it.Name + " to " + f.Fixed + " or later"
		} else {
			f.Do = "Update " + it.Name + ": its version could not be compared with the fix"
		}
		out = append(out, *f)
	}
	return out
}

func lowerFix(a, b string) bool {
	c, ok := version.Dotted(a, b)
	return ok && c < 0
}

// unmappedBrave: a Brave version its release notes do not list has no known Chromium base.
func unmappedBrave(it inventory.Item, key string, chrome []advisory.ChromeRelease, inputs []string) []findings.Finding {
	out := []findings.Finding{{Advisory: "brave-chromium-unknown", Item: key, Reader: "programs", Product: it.Name, Installed: it.Version,
		Tier: findings.Possibly, Reason: findings.ReasonVersionUnknown, What: "Brave's Chromium version could not be read",
		Do: "Update Brave: its Chromium version could not be read", Inputs: slices.Clone(inputs)}}
	seen := map[string]bool{}
	for _, r := range chrome {
		for _, cve := range r.InTheWild {
			if seen[cve] {
				continue
			}
			seen[cve] = true
			out = append(out, findings.Finding{Advisory: cve, Item: key, Reader: "programs", Product: it.Name, Installed: it.Version,
				Fixed: r.Fixed, // Chrome's fix: the item clears once Brave's Chromium reaches it (second review C1)
				Tier:  findings.Urgent, Reason: findings.ReasonExploitedUnknown, What: "Actively exploited in Chromium: " + cve,
				Do:    "Check your version of Brave: it could not be compared with Chrome's fix " + r.Fixed,
				Links: []string{"https://www.cve.org/CVERecord?id=" + cve}, Inputs: slices.Clone(inputs)})
		}
	}
	return out
}
