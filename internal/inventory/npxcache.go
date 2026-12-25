package inventory

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// npmExact is an exact npm version: three numbers, with an optional pre-release or build suffix.
// "1" and "1.2" are ranges to npm ("1.x", "1.2.x"), never a version to ask OSV about (second 3b
// review M6).
var npmExact = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$`)

// npmName is a package name that is safe as a path under node_modules: an optional scope, then a
// name; never "..", a drive or a separator.
var npmName = regexp.MustCompile(`^(@[A-Za-z0-9][A-Za-z0-9._-]*/)?[A-Za-z0-9][A-Za-z0-9._-]*$`)

const (
	maxNpxPackageJSON = 64 << 10
	maxNpxLock        = 4 << 20
	npmPublicRegistry = "https://registry.npmjs.org/"
)

// Skipped texts of the npx cache (fixed words).
const (
	skipNpxNoPackageJSON = "npx cache entry without package.json"
	skipNpxSeveral       = "npx cache entry with several packages"
	skipNpxNoLock        = "npx cache entry without a lock"
	skipNpxNotPublic     = "npx cache entry not from the public registry"
	skipNpxUnreadable    = "npx cache entry unreadable"
)

// NpmCacheDir is npm's cache folder: npm_config_cache (any case npm reads) when set, else
// <localAppData>\npm-cache.
func NpmCacheDir(getenv func(string) string, localAppData string) string {
	for _, k := range []string{"npm_config_cache", "NPM_CONFIG_CACHE"} {
		if v := getenv(k); v != "" {
			return v
		}
	}
	if localAppData == "" {
		return ""
	}
	return filepath.Join(localAppData, "npm-cache")
}

// NpxCacheVersions reads npx's cache (<cacheDir>\_npx\<hash>\): each entry installs one package,
// whose exact version is in node_modules\<name>\package.json and in the entry's lock, which also
// says where it came from (probe finding 8). A version is kept only when the lock agrees with it
// and resolved it from the public registry. Versions are collected per name, deduplicated and
// sorted; everything else is counted under fixed text, never guessed.
func NpxCacheVersions(cacheDir string) (versions map[string][]string, skipped map[string]int) {
	versions, skipped = map[string][]string{}, map[string]int{}
	if cacheDir == "" {
		return versions, skipped
	}
	seen := map[string]map[string]bool{}
	for _, entry := range envFolders(filepath.Join(cacheDir, "_npx"), skipped) {
		name, ver, why := npxEntryVersion(entry)
		if why != "" {
			skipped[why]++
			continue
		}
		if seen[name] == nil {
			seen[name] = map[string]bool{}
		}
		if !seen[name][ver] {
			seen[name][ver] = true
			versions[name] = append(versions[name], ver)
		}
	}
	for _, vs := range versions {
		sort.Strings(vs)
	}
	return versions, skipped
}

// npxEntryVersion reads one cache entry: its one package's name and exact version, or why not.
func npxEntryVersion(entry string) (name, version, why string) {
	var top struct {
		Dependencies map[string]string `json:"dependencies"`
	}
	switch err := readCapped(filepath.Join(entry, "package.json"), maxNpxPackageJSON, &top); {
	case errors.Is(err, fs.ErrNotExist):
		return "", "", skipNpxNoPackageJSON
	case err != nil:
		return "", "", skipNpxUnreadable
	}
	if len(top.Dependencies) != 1 {
		return "", "", skipNpxSeveral
	}
	for n := range top.Dependencies {
		name = n
	}
	if !npmName.MatchString(name) {
		return "", "", skipNpxUnreadable
	}
	var installed struct {
		Version string `json:"version"`
	}
	if err := readCapped(filepath.Join(entry, "node_modules", filepath.FromSlash(name), "package.json"), maxNpxPackageJSON, &installed); err != nil ||
		!npmExact.MatchString(installed.Version) {
		return "", "", skipNpxUnreadable
	}
	var lock struct {
		Packages map[string]struct {
			Version  string `json:"version"`
			Resolved string `json:"resolved"`
		} `json:"packages"`
	}
	switch err := readCapped(filepath.Join(entry, "package-lock.json"), maxNpxLock, &lock); {
	case errors.Is(err, fs.ErrNotExist):
		return "", "", skipNpxNoLock
	case err != nil:
		return "", "", skipNpxUnreadable
	}
	p, ok := lock.Packages["node_modules/"+name]
	if !ok || p.Version != installed.Version || !strings.HasPrefix(p.Resolved, npmPublicRegistry) {
		return "", "", skipNpxNotPublic
	}
	return name, installed.Version, ""
}

// readCapped decodes a JSON file of at most max bytes (a larger one is an error, never read).
func readCapped(p string, max int64, v any) error {
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() || fi.Size() > max {
		return errors.New("not a regular file within its size cap")
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}
