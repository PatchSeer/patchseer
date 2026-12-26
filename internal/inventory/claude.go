package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/patchseer/patchseer/internal/version"
)

type ClaudeCodeCLI struct {
	AppData string
	Home    string        // the native install is %USERPROFILE%\.local\bin\claude.exe
	Run     commandRunner // runs the native claude.exe; nil means runCommand
	// LocalAppData holds the desktop app's own Claude Code builds,
	// <LocalAppData>\Claude-Data\<family>\claude-code\<version>\<hash>\claude.exe (Question 49):
	// the newest kept version is installed, read from its folder name; it is never run.
	LocalAppData string
}

// desktopVersion is a desktop-app Claude Code version folder's name.
var desktopVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)

// desktopClaudeCode returns the newest desktop-app Claude Code version kept under localAppData
// that holds a claude.exe one level down, counting the older ones and the incomplete ones. No link
// is followed; "" when there is none.
func desktopClaudeCode(localAppData string, skipped map[string]int) string {
	var versions []string
	for _, family := range envFolders(filepath.Join(localAppData, "Claude-Data"), map[string]int{}) {
		for _, dir := range envFolders(filepath.Join(family, "claude-code"), map[string]int{}) {
			if !desktopVersion.MatchString(filepath.Base(dir)) {
				continue
			}
			found := false
			for _, h := range envFolders(dir, map[string]int{}) {
				found = found || regularFile(filepath.Join(h, "claude.exe"))
			}
			if !found {
				skipped["desktop-app Claude Code folder without claude.exe"]++
				continue
			}
			versions = append(versions, filepath.Base(dir))
		}
	}
	newest := ""
	for _, v := range versions {
		if c, ok := version.Dotted(v, newest); newest == "" || (ok && c > 0) {
			newest = v
		}
	}
	if len(versions) > 1 {
		skipped["older desktop-app Claude Code kept"] += len(versions) - 1
	}
	return newest
}

func (ClaudeCodeCLI) Name() string { return "claude_code" }

// claudeVersion is the whole of `claude.exe --version` output: a version, optionally followed by
// " (Claude Code)". Any other output (an update notice naming a newer version, say) is no version:
// a loud failure, never the first x.y.z it happens to contain (3a final review).
var claudeVersion = regexp.MustCompile(`^\s*([0-9]+\.[0-9]+\.[0-9]+)(\s+\(Claude Code\))?\s*$`)

// Read reads both ways Claude Code is installed on Windows: the npm package's package.json, and
// the native claude.exe, whose version only the program itself can tell, so it is run with
// --version by absolute path (spec §4.4). Both installed means two items; neither, not present.
func (c ClaudeCodeCLI) Read(ctx context.Context) Result {
	res := newResult("claude_code")
	var items []Item
	p := filepath.Join(c.AppData, "npm", "node_modules", "@anthropic-ai", "claude-code", "package.json")
	b, err := os.ReadFile(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		res.Err = "claude-code package.json unreadable: " + osCause(err).Error()
		return res
	default:
		var pj struct{ Name, Version string }
		if err := json.Unmarshal(b, &pj); err != nil {
			res.Err = decodeError("claude-code package.json", err)
			return res
		}
		if pj.Version == "" {
			res.Err = "claude-code package.json has no version"
			return res
		}
		v, hidden := cleanText(pj.Version)
		items = append(items, markHidden(claudeCodeItem(v, p), hidden))
	}
	if c.Home != "" {
		exe := filepath.Join(c.Home, ".local", "bin", "claude.exe")
		if _, err := os.Stat(exe); err == nil {
			run := c.Run
			if run == nil {
				run = runCommand
			}
			out, err := run(ctx, exe, "--version")
			if err != nil {
				res.Err = "claude.exe --version failed: " + osCause(err).Error()
				return res
			}
			// The raw output: only ASCII digits and dots are kept, and a number broken by an
			// invisible character is no version (a loud failure, not a guess).
			m := claudeVersion.FindStringSubmatch(string(out))
			if m == nil {
				res.Err = "claude.exe --version printed no version"
				return res
			}
			items = append(items, claudeCodeItem(m[1], "native"))
		}
	}
	if c.LocalAppData != "" {
		if v := desktopClaudeCode(c.LocalAppData, res.Skipped); v != "" {
			items = append(items, claudeCodeItem(v, "desktop-app"))
		}
	}
	if len(items) == 0 {
		res.Present = false
		return res
	}
	res.Count, res.Items = len(items), items
	return res
}

func claudeCodeItem(version, source string) Item {
	return Item{Kind: KindClaudeCode, Name: "claude-code", ID: "npm:@anthropic-ai/claude-code@" + version, Version: version, Source: source}
}

type ClaudePlugins struct{ Home string }

func (ClaudePlugins) Name() string { return "claude_plugins" }

func (c ClaudePlugins) Read(ctx context.Context) Result {
	res := newResult("claude_plugins")
	p := filepath.Join(c.Home, ".claude", "plugins", "installed_plugins.json")
	b, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		res.Present = false
		return res
	}
	if err != nil {
		res.Err = "installed_plugins.json unreadable: " + osCause(err).Error()
		return res
	}
	var doc struct {
		Version int `json:"version"`
		Plugins map[string][]struct {
			Scope   string `json:"scope"`
			Version string `json:"version"`
		} `json:"plugins"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		res.Err = decodeError("installed_plugins.json", err) // a type error would name a plugin
		return res
	}
	if doc.Version != 2 {
		res.Err = fmt.Sprintf("installed_plugins.json is version %d; this reader knows version 2", doc.Version)
		return res
	}
	res.Units = 1                                           // the one file, read (Question 43)
	res.Empty = doc.Plugins != nil && len(doc.Plugins) == 0 // "plugins": {} (an absent key proves nothing)
	names := make([]string, 0, len(doc.Plugins))
	for n := range doc.Plugins {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		for _, e := range doc.Plugins[n] {
			res.Count++
			name, r1 := cleanText(n)
			ver, r2 := cleanText(e.Version)
			scope, r3 := cleanText(e.Scope)
			res.Items = append(res.Items, markHidden(Item{Kind: KindClaudePlugin, Name: name, Version: ver, ID: name, Source: p,
				Extra: map[string]string{"scope": scope}}, r1, r2, r3))
		}
	}
	return res
}

// mcpServerConfig deliberately has NO headers or other fields: what is not declared here is never
// kept (spec §4.3). Args are read only to find the package identifier; env only for its key
// names, never its values (envNames, Question 23 (a)).
type mcpServerConfig struct {
	Type    string   `json:"type"`
	Command string   `json:"command"`
	Args    []string `json:"args"`
	URL     string   `json:"url"`
	Env     envNames `json:"env"`
}

type MCPServers struct {
	Home         string
	ProjectRoots []string
	// Launchers is where npx, bunx, pnpx (and, from Task 3, uvx and pipx) install from, read from
	// configuration files and variables (ReadLauncherConfig). A server's package is also checked
	// against the .npmrc files of every folder Claude Code may start it in.
	Launchers LauncherConfig
	// NpmCache is npm's cache folder (NpmCacheDir), read for an unversioned npx server's exact
	// version; empty reads none.
	NpmCache string
	// Remote reports a path on a network share (nil: remotePath).
	Remote func(string) bool
}

func (MCPServers) Name() string { return "mcp_servers" }

// remote is Remote, else remotePath.
func (m MCPServers) remote(p string) bool {
	if m.Remote != nil {
		return m.Remote(p)
	}
	return remotePath(p)
}

// Skipped reasons for a project .mcp.json named by ~/.claude.json that was not looked at: the
// runner then lets no MCP urgent item resolve (second review I8), so both spellings live here once.
const (
	SkipMCPUnreadable   = "project .mcp.json named by .claude.json unreadable"
	SkipMCPDriveMissing = "project .mcp.json on a drive that is not present"
)

func (m MCPServers) Read(ctx context.Context) Result {
	res := newResult("mcp_servers")
	res.Present = false
	claudeJSON := filepath.Join(m.Home, ".claude.json")
	files := []string{claudeJSON, filepath.Join(m.Home, ".claude", "settings.json")}
	for _, root := range m.ProjectRoots {
		files = append(files, filepath.Join(root, ".mcp.json"))
		if entries, err := os.ReadDir(root); err == nil {
			for _, e := range entries {
				if e.IsDir() {
					files = append(files, filepath.Join(root, e.Name(), ".mcp.json"))
				}
			}
		}
	}
	seen := map[string]bool{}
	for _, f := range files {
		seen[fileKey(f)] = true
	}
	listed := len(files)
	// For Empty: an mcpServers object was seen (or ~/.claude.json is Claude Code's own shape with no
	// mcpServers key anywhere: Question 28), and no file was left unread.
	declared, allRead, projectsOnly := false, true, false
	for i := 0; i < len(files); i++ { // files grows: ~/.claude.json names more project folders
		f := files[i]
		b, err := os.ReadFile(f)
		if errors.Is(err, fs.ErrNotExist) {
			if _, verr := os.Stat(volumeRoot(f)); i >= listed && verr != nil { // the drive is gone (unplugged), not the project
				res.Skipped[SkipMCPDriveMissing]++
				res.Unread++ // not examined: nothing from this reader resolves (Question 42)
				allRead = false
			}
			continue
		}
		res.Present = true
		if err != nil && i >= listed { // a folder Claude Code once opened may be locked or offline now
			res.Skipped[SkipMCPUnreadable]++
			res.Unread++
			allRead = false
			continue
		}
		if err != nil {
			res.Err = fmt.Sprintf("%s: %v", filepath.Base(f), osCause(err))
			return res
		}
		items, n, notPackages, err := parseMCPFile(b, f)
		if err != nil { // a type error would name a project folder or an MCP server
			res.Err = decodeError(filepath.Base(f), err)
			return res
		}
		if notPackages > 0 {
			res.Skipped["uvx --with value not a registry package"] += notPackages
		}
		res.Units++ // a configuration file read (Question 43)
		res.Count += n
		res.Items = append(res.Items, items...)
		declared = declared || mcpDeclared(b)
		if f != claudeJSON {
			continue
		}
		projectsOnly = mcpProjectsOnly(b)
		// The folders Claude Code has opened may each hold a .mcp.json. Their names only open
		// that file: never stored, printed or put in an error.
		for _, dir := range mcpProjectDirs(b) {
			switch {
			case m.remote(dir): // a \\host path or a mapped network drive (Question 57)
				res.Skipped["project folder on a network share not read"]++ // opening one sends credentials
				res.Unread++
				allRead = false
			case filepath.IsAbs(dir):
				if p := filepath.Join(dir, ".mcp.json"); !seen[fileKey(p)] {
					seen[fileKey(p)] = true
					files = append(files, p)
				}
			}
		}
	}
	res.Empty = res.Count == 0 && (declared || projectsOnly) && allRead
	m.applyLaunchers(res.Items, files)
	m.applyNpmLinks(res.Items)
	m.applyNpxCache(&res)
	return res
}

// applyNpxCache gives a public npx server run without a version the exact version npx's cache
// holds for its package (deviation 8), when every cached entry agrees; several versions are
// counted, never chosen. The cache is read once, and only when such a server exists.
func (m MCPServers) applyNpxCache(res *Result) {
	unversioned := func(it Item) bool {
		return it.Kind == KindMCPServer && it.Public && it.Extra["launcher"] == "npx" && it.Version == "" && it.Extra["package"] != ""
	}
	if m.NpmCache == "" || !slices.ContainsFunc(res.Items, unversioned) {
		return
	}
	if m.remote(m.NpmCache) { // npm_config_cache on a share: never opened; no cached version, as with no cache
		res.Skipped["npm cache on a network share (not read)"]++
		return
	}
	versions, skipped := NpxCacheVersions(m.NpmCache)
	for k, v := range skipped {
		res.Skipped[k] += v
	}
	for i := range res.Items {
		it := &res.Items[i]
		if !unversioned(*it) {
			continue
		}
		switch vs := versions[it.Extra["package"]]; len(vs) {
		case 0:
		case 1:
			it.Version, it.Extra["version_from"] = vs[0], "npx cache"
		default:
			res.Skipped["npx cache ambiguous"]++
		}
	}
}

// applyLaunchers makes private every public server whose launcher is configured to install that
// package from somewhere other than the public registry. The folders are those of every
// configuration file listed (the home folder, the project roots, their subfolders, the projects
// ~/.claude.json names): Claude Code may start a server in any of them, so all are read.
func (m MCPServers) applyLaunchers(items []Item, files []string) {
	dirs := make([]string, 0, len(files))
	for _, f := range files {
		dirs = append(dirs, filepath.Dir(f))
	}
	project := NpmrcUpFrom(dirs, os.ReadFile)
	uvProject, uvRead := false, false // a project's uv.toml, pyproject.toml or venv pip.ini: read once, if a uvx server needs it
	for i := range items {
		it := &items[i]
		extra := it.Kind == KindPackage && it.Extra["mcp_extra"] == "1" // a uvx --with package: uv's rules, as its server
		if (it.Kind != KindMCPServer && !extra) || !it.Public {
			continue
		}
		var reg NpmRegistries
		switch it.Extra["launcher"] {
		case "npx":
			reg = m.Launchers.Npm
		case "bunx":
			reg = m.Launchers.Bun
		case "pnpx":
			reg = m.Launchers.Pnpm
		case "uvx":
			if !uvRead {
				uvRead = true
				for _, d := range dirs {
					if !strings.HasPrefix(d, `\\`) && !strings.HasPrefix(d, "//") && ProjectIndexPrivate(d, volumeRoot(d), os.ReadFile) {
						uvProject = true
						break
					}
				}
			}
			if m.Launchers.Uv || uvProject {
				it.Public = false
				it.Extra["private"] = "uv configuration"
			}
			continue
		case "pipx":
			if m.Launchers.Pip {
				it.Public = false
				it.Extra["private"] = "pip configuration"
			}
			continue
		default:
			continue
		}
		if reg.Union(project).Private(it.Extra["package"]) {
			it.Public = false
			it.Extra["private"] = "npm configuration"
		}
	}
}

// mcpDeclared reports whether the file has an mcpServers object, at the top or in a project,
// even an empty one: evidence that the list is empty. An absent key or null proves nothing.
func mcpDeclared(b []byte) bool {
	var doc struct {
		MCPServers map[string]json.RawMessage `json:"mcpServers"`
		Projects   map[string]struct {
			MCPServers map[string]json.RawMessage `json:"mcpServers"`
		} `json:"projects"`
	}
	if json.Unmarshal(b, &doc) != nil {
		return false
	}
	if doc.MCPServers != nil {
		return true
	}
	for _, p := range doc.Projects {
		if p.MCPServers != nil {
			return true
		}
	}
	return false
}

// mcpProjectsOnly (Question 28): ~/.claude.json has Claude Code's own top-level "projects" object
// and no "mcpServers" key at the top or in any project. Claude Code does not write mcpServers into
// every project, so this file shape is evidence of "no MCP server"; any other shape proves nothing.
func mcpProjectsOnly(b []byte) bool {
	var doc struct {
		MCPServers json.RawMessage `json:"mcpServers"` // present (even null): not this shape
		Projects   map[string]struct {
			MCPServers json.RawMessage `json:"mcpServers"`
		} `json:"projects"`
	}
	if json.Unmarshal(b, &doc) != nil || doc.MCPServers != nil || doc.Projects == nil {
		return false
	}
	for _, p := range doc.Projects {
		if p.MCPServers != nil {
			return false
		}
	}
	return true
}

// mcpProjectDirs returns the keys of ~/.claude.json's "projects" map.
func mcpProjectDirs(b []byte) []string {
	var doc struct {
		Projects map[string]json.RawMessage `json:"projects"`
	}
	if json.Unmarshal(b, &doc) != nil {
		return nil
	}
	return sortedKeys(doc.Projects)
}

// fileKey compares paths as Windows does: slash direction and letter case do not matter.
func fileKey(p string) string { return strings.ToLower(filepath.Clean(p)) }

// parseMCPFile returns the file's servers and, for each uvx --with value that names a registry
// package, a package item of its own (milestone 3d); notPackages counts the --with values that do
// not (a path, a URL, a requirement with extras or a range), which are never sent.
func parseMCPFile(b []byte, file string) (items []Item, n, notPackages int, err error) {
	var doc struct {
		MCPServers map[string]mcpServerConfig `json:"mcpServers"`
		Projects   map[string]struct {
			MCPServers map[string]mcpServerConfig `json:"mcpServers"`
		} `json:"projects"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, 0, 0, err
	}
	add := func(name string, cfg mcpServerConfig, scope string) {
		id, launcher, public, extras := mcpIdentity(cfg)
		n, r1 := cleanText(name)
		typ, r2 := cleanText(cfg.Type)
		// Whether the command line hid characters, and nothing else, leaves this line: the
		// command, URL and arguments can hold a secret. The joiner is a space, which Clean keeps.
		_, r3 := cleanText(cfg.Command + " " + cfg.URL + " " + strings.Join(cfg.Args, " "))
		eco, pkg, ver := mcpPackage(id, launcher) // id is already cleaned
		extra := map[string]string{"type": typ, "launcher": launcher, "scope": scope}
		if pkg != "" {
			extra["package"] = pkg
		}
		items = append(items, markHidden(Item{Kind: KindMCPServer, Name: n, ID: id, Version: ver, Ecosystem: eco, Public: public,
			Source: filepath.Base(file), Extra: extra}, r1, r2, r3))
		for _, x := range extras { // each a package of its own, as public as its server (applyLaunchers)
			if x == "" {
				notPackages++
				continue
			}
			xeco, xname, xver := mcpPackage(x, "uvx")
			xname = strings.ToLower(xname)
			items = append(items, Item{Kind: KindPackage, Ecosystem: xeco, Name: xname, Version: xver, Public: public,
				ID: xeco + ":" + xname + "@" + xver, Source: filepath.Base(file),
				Extra: map[string]string{"mcp_extra": "1", "launcher": "uvx", "server": n}})
		}
	}
	for _, name := range sortedKeys(doc.MCPServers) {
		add(name, doc.MCPServers[name], "user")
	}
	for _, p := range sortedKeys(doc.Projects) {
		for _, name := range sortedKeys(doc.Projects[p].MCPServers) {
			add(name, doc.Projects[p].MCPServers[name], "project")
		}
	}
	return items, len(items), notPackages, nil
}

// launcherSwitches are launcher flags that take no value.
var launcherSwitches = map[string]bool{
	"-y": true, "--yes": true, "-q": true, "--quiet": true, "--no-install": true,
	"--prefer-offline": true, "--offline": true, "--isolated": true, "--no-cache": true,
}

// launcherValueFlags take a value that never names the package or a registry (a log level, a
// cache folder, a Python version): a value given as the next argument is skipped. Any other flag,
// with or without "=", may carry a secret, the package itself or another registry, so the server
// is "unknown" and private (Question 18: fail closed). Never add a flag that can point the
// launcher at another registry, index or config file (--registry, --userconfig, --globalconfig,
// --prefix, --index-url, -i, --index, --extra-index-url, --default-index, --find-links, -f,
// --config-file): TestMCPRegistryOrIndexFlagIsPrivate pins them (plan review security F4). For
// uvx, -p is --python. uvx --with names an extra requirement installed beside the package, not a
// registry: its value is skipped and never sent (TestMCPPipxRunAndUvxWith).
var launcherValueFlags = map[string]bool{
	"--loglevel": true, "--cache": true, "--cache-dir": true, "--python": true,
	"--python-preference": true, "--with": true,
}

// packageFlags name the package to install (uvx --from, npx -p, pipx run --spec, ...). When one
// is present the trailing argument is only a command name, which may be the user's own tool:
// never public.
var packageFlags = map[string]bool{"--from": true, "-p": true, "--package": true, "--spec": true}

// packageIdentity accepts a package-flag value only if it looks like a registry package; a git
// URL, path or anything else makes the server "unknown" and private.
func packageIdentity(value, launcher string) (id, l string, public bool) {
	if !packageSpec.MatchString(value) {
		return "unknown", launcher, false
	}
	spec, _ := cleanText(value)
	return spec, launcher, true
}

// packageSpec is a registry package name with an optional version ("@scope/name@1.2.3",
// "name==1.2.3"). Paths, URLs and anything with other characters never match.
var packageSpec = regexp.MustCompile(`^(@[A-Za-z0-9][A-Za-z0-9._-]*/)?[A-Za-z0-9][A-Za-z0-9._-]*(@[A-Za-z0-9._^~<>=*-]+|==[A-Za-z0-9._+!-]+)?$`)

// withExtra is one uvx --with value as a package spec, or "" when it is not a registry package (a
// path, a URL, a requirement with brackets or a range): counted, never sent.
func withExtra(v string) string {
	if !packageSpec.MatchString(v) {
		return ""
	}
	s, _ := cleanText(v)
	return s
}

// mcpIdentity names what an MCP server runs WITHOUT keeping any secret: a package spec for
// npx/uvx-style launchers, the host for HTTP servers, "local:<program>" otherwise. extras are
// uvx's --with values (milestone 3d): each a package spec, or "" for a value that is not one.
func mcpIdentity(cfg mcpServerConfig) (id, launcher string, public bool, extras []string) {
	if cfg.URL != "" {
		if u, err := url.Parse(cfg.URL); err == nil && u.Hostname() != "" {
			h, _ := cleanText(u.Hostname())
			return "host:" + h, "http", false, nil
		}
		return "host:unparseable", "http", false, nil
	}
	base := strings.ToLower(filepath.Base(cfg.Command))
	base = strings.TrimSuffix(strings.TrimSuffix(base, ".cmd"), ".exe")
	// "cmd /c npx -y pkg" runs the program named after /c: identify that one. Only this plain
	// form: /k, /s or one quoted command string ("npx -y pkg" as a single argument) stays
	// local:cmd, because splitting a command line could take a secret for a package name.
	if base == "cmd" && len(cfg.Args) >= 2 && strings.EqualFold(cfg.Args[0], "/c") && !strings.ContainsAny(cfg.Args[1], " \t") {
		return mcpIdentity(mcpServerConfig{Command: cfg.Args[1], Args: cfg.Args[2:], Env: cfg.Env}) // the env applies to what runs
	}
	switch base {
	case "npx", "bunx", "pnpx", "uvx", "pipx":
		// An env key naming a registry or index can make the launcher install a private package
		// (Question 23 (a)): unknown and private, whatever the arguments say.
		if cfg.Env.registry {
			return "unknown", base, false, nil
		}
		args := cfg.Args
		if base == "pipx" { // only "pipx run <pkg>" runs a package; install, inject and the rest do not
			if len(args) == 0 || args[0] != "run" {
				return "unknown", base, false, nil
			}
			args = args[1:]
		}
		// Launcher options come before the command, in any order: every one is read up to the
		// first argument that is not an option, after a package flag too (plan re-review).
		pkg := "" // what a package flag (--from, -p, ...) named
		skipValue, namesPackage, withNext := false, false, false
		for _, a := range args {
			if namesPackage { // --from / -p VALUE: the value IS the package; options may still follow
				id, _, public := packageIdentity(a, base)
				if !public {
					return "unknown", base, false, extras
				}
				pkg, namesPackage = id, false
				continue
			}
			if skipValue { // the value of a known launcher option: never the package
				skipValue = false
				if withNext { // uvx --with VALUE: an extra requirement installed beside the package
					extras, withNext = append(extras, withExtra(a)), false
				}
				continue
			}
			if strings.HasPrefix(a, "-") {
				flag, value, hasValue := strings.Cut(a, "=")
				uvPython := base == "uvx" && flag == "-p"
				switch {
				case packageFlags[flag] && !uvPython:
					if !hasValue {
						namesPackage = true
						continue
					}
					id, _, public := packageIdentity(value, base)
					if !public {
						return "unknown", base, false, extras
					}
					pkg = id
				case launcherSwitches[flag] && !hasValue:
				case launcherValueFlags[flag] || uvPython:
					skipValue = !hasValue
					if base == "uvx" && flag == "--with" {
						if hasValue {
							extras = append(extras, withExtra(value))
						} else {
							withNext = true
						}
					}
				default: // an unknown flag, with or without "=": a secret, the package or another registry
					return "unknown", base, false, extras
				}
				continue
			}
			if pkg != "" { // after a package flag this is only a command name, which may be the user's own tool
				return pkg, base, true, extras
			}
			if !packageSpec.MatchString(a) { // a path, URL or anything else: never sent anywhere
				return "unknown", base, false, extras
			}
			spec, _ := cleanText(a)
			return spec, base, true, extras
		}
		if pkg != "" && !namesPackage {
			return pkg, base, true, extras
		}
		return "unknown", base, false, extras
	}
	b, _ := cleanText(base)
	return "local:" + b, b, false, nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
