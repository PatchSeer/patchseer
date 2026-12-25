package sources

import (
	"errors"
	"regexp"
	"strings"

	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/translate"
)

// Gate says which installed thing a source (or one GitHub repo) is about, or which setting
// chooses it. Only the setting ever decides a fetch (FetchList, Question 17); the installed
// things serve matching (GateItems).
type Gate struct {
	WingetIDs    []string `json:"winget_ids,omitempty"`    // winget PackageIdentifier, compared case-insensitively
	ProgramNames []string `json:"program_names,omitempty"` // translate.Normalize(DisplayName) equals it, or starts with it + " "
	StoreApps    []string `json:"store_apps,omitempty"`    // a Store package name or a prefix of one, case-insensitive
	Readers      []string `json:"readers,omitempty"`       // an inventory reader that returned at least one item
	Packages     []string `json:"packages,omitempty"`      // "<ecosystem>:<name>", case-insensitive, from the lockfiles reader
	Setting      string   `json:"setting,omitempty"`       // "phone_bulletins:<value>" or "always_fetch" (off unless settings.json lists the source's ID there)
	// VersionUnknown: the installed product's version is not the advisories' version line (Docker
	// Desktop against moby's, Question 36), so a matcher counts it instead of comparing.
	VersionUnknown bool `json:"version_unknown,omitempty"`
	// AdvisoryPackages: only vulnerabilities of these package names (case-insensitive) apply to
	// the gate's items, for a repo whose advisories cover several products (Question 37). Only on
	// a repo_when_installed gate; no list means every name applies.
	AdvisoryPackages []string `json:"advisory_packages,omitempty"`
	// StoreFamilies: a Store package family name ("Claude_pzs8sxrjxfjjc"), fixed by its signing
	// identity and the same on every PC, compared exactly and case-insensitively (milestone 3d,
	// Question 37): never a prefix another product's name would match.
	StoreFamilies []string `json:"store_families,omitempty"`
}

// storeFamily is a package family name: the package name, "_", and the publisher's 13-character hash.
var storeFamily = regexp.MustCompile(`^[A-Za-z0-9.-]+_[a-z0-9]{13}$`)

// repoGateKey is a repo_when_installed key: "<owner>/<repo>", optionally "#<label>" so one
// repository's advisories can gate two products (milestone 3d: anthropics/claude-code#desktop).
var repoGateKey = regexp.MustCompile(`^([A-Za-z0-9._-]+/[A-Za-z0-9._-]+)(#[a-z0-9-]+)?$`)

// RepoOf is the repository a repo_when_installed key names: the key without its label. The fetch
// rotation and the availability of a repo's advisories are per repository, never per label.
func RepoOf(key string) string {
	repo, _, _ := strings.Cut(key, "#")
	return repo
}

// Installed is what a gate's undecided check reads from a run: the readers that failed. (Needed,
// which read the rest, had no caller since Question 17 and went in milestone 3e, Question 59.)
type Installed struct {
	ReadersFailed map[string]bool // reader name -> true when its verdict is failed or below_floor
}

var settingRe = regexp.MustCompile(`^(phone_bulletins:[a-z0-9_-]+|always_fetch)$`)

// undecided: a reader this gate depends on failed, so the product may be installed unseen. A
// setting is the user's explicit choice and is never undecided.
func (in Installed) undecided(g Gate) bool {
	if (len(g.WingetIDs) > 0 && in.ReadersFailed["winget"]) ||
		(len(g.ProgramNames) > 0 && in.ReadersFailed["programs"]) ||
		((len(g.StoreApps) > 0 || len(g.StoreFamilies) > 0) && in.ReadersFailed["store_apps"]) ||
		(len(g.Packages) > 0 && in.ReadersFailed["lockfiles"]) {
		return true
	}
	for _, r := range g.Readers {
		if in.ReadersFailed[r] {
			return true
		}
	}
	return false
}

// validate refuses a gate that could never match: one naming nothing (version_unknown and
// advisory_packages name nothing installed), an empty entry, a program name that normalises to
// nothing, a package without its ecosystem, or a malformed setting.
func (g Gate) validate() error {
	if len(g.WingetIDs)+len(g.ProgramNames)+len(g.StoreApps)+len(g.Readers)+len(g.Packages)+len(g.StoreFamilies) == 0 && g.Setting == "" {
		return errors.New("a gate must name at least one installed thing or a setting")
	}
	for _, list := range [][]string{g.WingetIDs, g.StoreApps, g.Readers, g.Packages, g.AdvisoryPackages, g.StoreFamilies} {
		for _, v := range list {
			if strings.TrimSpace(v) == "" {
				return errors.New("a gate entry is empty")
			}
		}
	}
	for _, f := range g.StoreFamilies {
		if !storeFamily.MatchString(f) {
			return errors.New(`a gate store family must be "<package name>_<13-character publisher hash>"`)
		}
	}
	for _, v := range g.ProgramNames {
		if translate.Normalize(v) == "" {
			return errors.New("a gate program name normalises to nothing")
		}
	}
	for _, p := range g.Packages {
		if eco, name, ok := strings.Cut(p, ":"); !ok || eco == "" || name == "" {
			return errors.New(`a gate package must be "<ecosystem>:<name>"`)
		}
	}
	if g.Setting != "" && !settingRe.MatchString(g.Setting) {
		return errors.New(`a gate setting must be "phone_bulletins:<value>" (lower case) or "always_fetch"`)
	}
	return nil
}

// GateItems returns the installed items gate g names, in this order: winget packages by ID
// (case-insensitive), registry programs by normalised name (equal, or followed by a space), Store
// apps by ID prefix (case-insensitive), every item of each named reader, and lockfile packages by
// "<ecosystem>:<name>" (case-insensitive). Nothing is deduplicated: a product can be both a winget
// package and a registry program, and the matcher keys each. undecided says a reader the gate
// depends on failed, so the product may be installed unseen.
func GateItems(g Gate, items []inventory.Item, byReader map[string][]inventory.Item, failed map[string]bool) (hits []inventory.Item, undecided bool) {
	for _, it := range items {
		if it.Kind != inventory.KindWingetPackage {
			continue
		}
		for _, id := range g.WingetIDs {
			if strings.EqualFold(it.ID, id) {
				hits = append(hits, it)
				break
			}
		}
	}
	for _, it := range items {
		if it.Kind != inventory.KindProgram {
			continue
		}
		n := translate.Normalize(it.Name)
		for _, name := range g.ProgramNames {
			if want := translate.Normalize(name); n == want || strings.HasPrefix(n, want+" ") {
				hits = append(hits, it)
				break
			}
		}
	}
	for _, it := range items {
		// a sparse package stands in for a desktop program: never the product (Question 48)
		if it.Kind != inventory.KindStoreApp || it.Extra["sparse"] == "1" {
			continue
		}
		hit := false
		for _, s := range g.StoreApps {
			hit = hit || strings.HasPrefix(strings.ToLower(it.ID), strings.ToLower(s))
		}
		for _, f := range g.StoreFamilies {
			hit = hit || (it.Extra["family"] != "" && strings.EqualFold(it.Extra["family"], f))
		}
		if hit {
			hits = append(hits, it)
		}
	}
	for _, r := range g.Readers {
		hits = append(hits, byReader[r]...)
	}
	for _, it := range items {
		if it.Kind != inventory.KindPackage {
			continue
		}
		key := strings.ToLower(it.Ecosystem + ":" + it.Name)
		for _, p := range g.Packages {
			if strings.ToLower(p) == key {
				hits = append(hits, it)
				break
			}
		}
	}
	return hits, Installed{ReadersFailed: failed}.undecided(g)
}
