package inventory

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
)

// PythonEnvs reads every Python environment's installed packages by their *.dist-info folder
// names (Question 35, milestone 3d): the interpreters registered under PEP 514, the user site, a
// Store Python's local packages, uv's interpreters and tools, pipx's environments, and the project
// .venv or venv folders (with pyvenv.cfg) under the project roots. Public PyPI names and versions
// reach OSV through osv.Build; a package installed from a path or URL, by an unknown or non-PyPI
// installer, or into an environment whose index is private never does (spec §2.3).
type PythonEnvs struct {
	Home, AppData, LocalAppData string
	Roots                       []string
	// UvDir defaults to <AppData>\uv; UvToolDir to <UvDir>\tools (UV_TOOL_DIR); UvPythonDir to
	// <UvDir>\python (UV_PYTHON_INSTALL_DIR); PipxHome (PIPX_HOME) to the first existing of
	// <Home>\pipx, <LocalAppData>\pipx and <Home>\.local\pipx.
	UvDir, UvToolDir, UvPythonDir, PipxHome string
	// PipPrivate and UvPrivate are pip's and uv's own index configuration (PipPrivateIndex,
	// UvPrivateIndex): an environment either may install into is not public.
	PipPrivate, UvPrivate bool
	// Registry returns the PEP 514 install folders (PythonRegistryPaths); nil reads none.
	Registry func() []string
	// Remote reports a path on a network share (nil: remotePath).
	Remote func(string) bool
}

func (PythonEnvs) Name() string { return "python_envs" }

// pyEnv is one environment to read: its kind, its site-packages folder, and whether the index it
// installs from is public.
type pyEnv struct {
	kind, site string
	public     bool
}

// Skipped texts of the Python environments reader (fixed words: status.json carries them).
const (
	skipVenvNoCfg     = "venv folder without pyvenv.cfg"
	skipEnvUnreadable = "unreadable environment"
	skipEnvNoSite     = "environment without Lib\\site-packages"
	skipEnvRemote     = "environment on a network share (not read)"
	skipEnvNoDrive    = "environment on a drive that is not present"
	skipLink          = "link not followed"
)

func (p PythonEnvs) Read(ctx context.Context) Result {
	res := newResult("python_envs")
	res.Present = false
	pub := !p.PipPrivate && !p.UvPrivate
	remote := p.Remote
	if remote == nil {
		remote = remotePath
	}
	// onShare: a folder from the registry, an environment variable or a default under the user's
	// folders that is on a network share is never listed or opened, and counts unread (Question 57).
	onShare := func(dir string) bool {
		if dir == "" || !remote(dir) {
			return false
		}
		res.Skipped[skipEnvRemote]++
		res.Unread++
		return true
	}
	sitesIn := func(dir string) []string { // each environment folder's Lib\site-packages
		if onShare(dir) {
			return nil
		}
		var out []string
		for _, d := range envFolders(dir, res.Skipped) {
			out = append(out, filepath.Join(d, "Lib", "site-packages"))
		}
		return out
	}
	var envs []pyEnv
	add := func(kind string, sites []string, public bool) {
		for _, s := range sites {
			envs = append(envs, pyEnv{kind, s, public})
		}
	}
	// The order decides a shared path's kind: uv's interpreters are also PEP 514-registered.
	uvDir, uvTool, uvPy := p.UvDir, p.UvToolDir, p.UvPythonDir
	if uvDir == "" && p.AppData != "" {
		uvDir = filepath.Join(p.AppData, "uv")
	}
	if uvTool == "" && uvDir != "" {
		uvTool = filepath.Join(uvDir, "tools")
	}
	if uvPy == "" && uvDir != "" {
		uvPy = filepath.Join(uvDir, "python")
	}
	add("uv_python", sitesIn(uvPy), pub)
	for _, s := range sitesIn(uvTool) {
		add("uv_tool", []string{s}, !p.UvPrivate && !uvReceiptPrivate(envDir(s), os.ReadFile))
	}
	if pipx := p.pipxHome(remote); pipx != "" {
		for _, s := range sitesIn(filepath.Join(pipx, "venvs")) {
			add("pipx", []string{s}, !p.PipPrivate && !pipxPrivate(envDir(s), p.UvPrivate, os.ReadFile))
		}
	}
	var registered []string
	if p.Registry != nil {
		registered = p.Registry()
	}
	// The user and Store folders do not say which Python filled them: any Python's own pip.ini counts.
	userPub := pub && !OwnPipPrivate(registered, remote, os.ReadFile)
	if p.AppData != "" && !onShare(filepath.Join(p.AppData, "Python")) {
		add("user", matchDirs(filepath.Join(p.AppData, "Python"), "Python*", "site-packages"), userPub)
	}
	if p.LocalAppData != "" && !onShare(filepath.Join(p.LocalAppData, "Packages")) {
		var stores []string
		for _, pkgDir := range matchDirs(filepath.Join(p.LocalAppData, "Packages"), "PythonSoftwareFoundation.Python.*", "LocalCache") {
			stores = append(stores, matchDirs(filepath.Join(pkgDir, "local-packages"), "Python*", "site-packages")...)
		}
		add("store", stores, userPub)
	}
	for _, r := range registered {
		if !onShare(r) {
			add("global", []string{filepath.Join(r, "Lib", "site-packages")}, pub)
		}
	}
	unreadable := res.Skipped["unreadable path"]
	_, err := walkProjects(ctx, p.Roots, res.Skipped, func(path, rel, root string, d fs.DirEntry) error {
		if !d.IsDir() {
			return nil
		}
		switch name := d.Name(); {
		case name == ".venv" || name == "venv":
			if regularFile(filepath.Join(path, "pyvenv.cfg")) {
				public := pub && !ProjectIndexPrivate(filepath.Dir(path), root, os.ReadFile)
				envs = append(envs, pyEnv{"venv", filepath.Join(path, "Lib", "site-packages"), public})
			} else {
				res.Skipped[skipVenvNoCfg]++
			}
			return fs.SkipDir
		case skipDirs[name] || graftFolder(path, d):
			return fs.SkipDir
		}
		return nil
	})
	// A project folder that could not be read may hold an environment: not examined (Question 42).
	res.Unread += res.Skipped["unreadable path"] - unreadable
	if err != nil {
		res.Err = "walking a project root: " + osCause(err).Error()
		return res
	}
	// Present only when a site-packages folder exists (final review I1): a pyvenv.cfg alone (a WSL
	// or MSYS2 venv, packages under lib\pythonX.Y) is counted below, never "present with 0".
	seen, merged := map[string]bool{}, map[string]Item{}
	for _, e := range envs {
		k := fileKey(e.site)
		if seen[k] { // a path several sources name (a registered uv interpreter) is read once
			continue
		}
		seen[k] = true
		if e.kind != "venv" && onShare(e.site) { // a project root is the user's own choice: never checked
			continue
		}
		fi, lerr := os.Lstat(e.site)
		if errors.Is(lerr, fs.ErrNotExist) {
			// A drive that is not there (an unplugged disk) was not looked at: unread, unlike a
			// folder gone from a drive that is (3d minor M3).
			if _, verr := os.Stat(volumeRoot(e.site)); verr != nil { // as the MCP reader tells a missing drive
				res.Skipped[skipEnvNoDrive]++
				res.Unread++
				continue
			}
			res.Skipped[skipEnvNoSite]++
			continue
		}
		res.Present = true
		if lerr == nil && fi.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
			res.Skipped[skipLink]++
			continue
		}
		// pip.ini in the environment's own folder; the user and Store folders have none of their own.
		public := e.public && (e.kind == "user" || e.kind == "store" || !ownPipPrivate(envDir(e.site), os.ReadFile))
		items, st, rerr := readSitePackages(e.site, public)
		if lerr != nil || rerr != nil {
			res.Unread++
			res.Skipped[skipEnvUnreadable]++
			continue
		}
		res.Units++
		res.Count += st.DistInfo - st.BadName
		for text, n := range map[string]int{
			"egg-info not read":                       st.EggInfo,
			"dist-info name not understood":           st.BadName,
			"installed from a path or URL (not sent)": st.DirectURL,
			"installer unknown (not sent)":            st.NoInstaller,
			"not installed from PyPI (not sent)":      st.NotPyPI,
			"large environment":                       st.Large,
		} {
			if n > 0 {
				res.Skipped[text] += n
			}
		}
		src, hidden := cleanText(e.site) // folder names are local text too
		for _, it := range items {
			it.Source = src
			it = markHidden(it, hidden)
			if it.Extra == nil {
				it.Extra = map[string]string{}
			}
			it.Extra["env"] = e.kind
			key := fmt.Sprintf("%s|%s|%s|%t", it.Ecosystem, it.Name, it.Version, it.Public)
			addCopy(merged, key, it)
		}
	}
	for _, it := range merged {
		res.Items = append(res.Items, it)
	}
	sort.Slice(res.Items, func(i, j int) bool {
		if res.Items[i].ID != res.Items[j].ID {
			return res.Items[i].ID < res.Items[j].ID
		}
		return !res.Items[i].Public && res.Items[j].Public
	})
	return res
}

// pipxHome is PipxHome, else the first existing of pipx's default homes. A default on a network
// share is returned unopened (never stat'ed), so the caller counts it unread.
func (p PythonEnvs) pipxHome(remote func(string) bool) string {
	if p.PipxHome != "" {
		return p.PipxHome
	}
	var candidates []string
	if p.Home != "" {
		candidates = append(candidates, filepath.Join(p.Home, "pipx"))
	}
	if p.LocalAppData != "" {
		candidates = append(candidates, filepath.Join(p.LocalAppData, "pipx"))
	}
	if p.Home != "" {
		candidates = append(candidates, filepath.Join(p.Home, ".local", "pipx"))
	}
	for _, c := range candidates {
		if remote(c) {
			return c
		}
		if fi, err := os.Stat(c); err == nil && fi.IsDir() {
			return c
		}
	}
	return ""
}

// envDir is the environment a Lib\site-packages folder is in.
func envDir(site string) string { return filepath.Dir(filepath.Dir(site)) }

// envFolders lists the folders directly inside dir (one environment each); a link or junction is
// counted and not followed. A dir that does not exist or cannot be listed holds none.
func envFolders(dir string, skipped map[string]int) []string {
	if dir == "" {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			continue
		}
		if info.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
			skipped[skipLink]++
			continue
		}
		if info.IsDir() {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	return out
}

// matchDirs returns <parent>\<name>\<under> for every folder name in parent matching pattern
// (filepath.Match on the name alone, so the user's own path is never read as a pattern).
func matchDirs(parent, pattern, under string) []string {
	entries, err := os.ReadDir(parent)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if ok, _ := filepath.Match(pattern, e.Name()); ok && e.IsDir() {
			out = append(out, filepath.Join(parent, e.Name(), under))
		}
	}
	return out
}
