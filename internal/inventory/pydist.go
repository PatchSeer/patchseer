package inventory

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// distInfoName is an installed distribution's metadata folder, "<name>-<version>.dist-info", where
// the name uses "_" for "-" (probe 2026-10-23, finding 2). The name never holds "-", so the
// separator is unambiguous.
var distInfoName = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._]*)-([0-9][A-Za-z0-9.!+_]*)\.dist-info$`)

var pypiSeparators = regexp.MustCompile(`[-_.]+`)

// pypiName is PEP 503's normalised name: lower case, every run of "-", "_" or "." one "-". It is
// the PyPI name on every one of the 274 folders the probe compared with METADATA, which is
// therefore never read.
func pypiName(s string) string {
	return pypiSeparators.ReplaceAllString(strings.ToLower(s), "-")
}

// pypiInstallers are the INSTALLER values of tools that install from PyPI (or its configured
// index, judged by the environment's own configuration). conda and anything else is not PyPI.
var pypiInstallers = map[string]bool{"pip": true, "uv": true, "pipx": true, "poetry": true, "pdm": true, "hatch": true, "rye": true, "flit": true}

// siteStat counts what readSitePackages saw: every .dist-info folder, the ones whose name was not
// understood, the .egg-info entries never read, and the packages kept private and why.
type siteStat struct{ DistInfo, EggInfo, BadName, DirectURL, NoInstaller, NotPyPI, Large int }

const (
	maxSiteEntries   = 20000
	maxInstallerSize = 64
)

// readSitePackages lists one site-packages folder: each *.dist-info folder is a package, named by
// its folder (two small files inside are looked at, nothing else). public is the environment's
// own verdict (its index configuration); a package installed from a path, a URL or editably
// (direct_url.json: the user's own project), with no INSTALLER, or by a non-PyPI installer is
// never public (spec §2.3 as amended for milestone 3d). An error listing the folder is returned
// as is: the caller counts it unread.
func readSitePackages(dir string, public bool) (items []Item, st siteStat, err error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, st, err
	}
	if len(entries) > maxSiteEntries {
		st.Large = 1
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasSuffix(name, ".egg-info") {
			st.EggInfo++
			continue
		}
		if !e.IsDir() || !strings.HasSuffix(name, ".dist-info") {
			continue
		}
		st.DistInfo++
		m := distInfoName.FindStringSubmatch(name)
		if m == nil {
			st.BadName++
			continue
		}
		it := pkg("PyPI", pypiName(m[1]), m[2], public)
		why := ""
		folder := filepath.Join(dir, name)
		switch {
		case !public:
			why = "pip or uv configuration"
		case regularFile(filepath.Join(folder, "direct_url.json")):
			why = "installed from a path or URL"
			st.DirectURL++
		case !regularFile(filepath.Join(folder, "INSTALLER")):
			why = "installer unknown"
			st.NoInstaller++
		case !pypiInstaller(filepath.Join(folder, "INSTALLER")):
			why = "not installed from PyPI"
			st.NotPyPI++
		}
		if why != "" {
			it.Public = false
			if it.Extra == nil {
				it.Extra = map[string]string{}
			}
			it.Extra["private"] = why
		}
		items = append(items, it)
	}
	return items, st, nil
}

// regularFile: p is a plain file (a link is not followed).
func regularFile(p string) bool {
	fi, err := os.Lstat(p)
	return err == nil && fi.Mode().IsRegular()
}

// pypiInstaller reads an INSTALLER file of at most 64 bytes: its trimmed, lower-cased text must
// name a PyPI installer. A larger or unreadable file is not one.
func pypiInstaller(p string) bool {
	fi, err := os.Lstat(p)
	if err != nil || fi.Size() > maxInstallerSize {
		return false
	}
	b, err := os.ReadFile(p)
	return err == nil && pypiInstallers[strings.ToLower(strings.TrimSpace(string(b)))]
}
