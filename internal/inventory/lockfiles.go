package inventory

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	pathpkg "path"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf16"
)

const maxWalkDepth = 6

var skipDirs = map[string]bool{
	"node_modules": true, ".venv": true, "venv": true, ".git": true,
	"target": true, "dist": true, "build": true,
	"testdata": true, // test data, not dependencies (Question 61: this repo's fixtures reached OSV)
}

// graftIndex: a folder named graft is skipped only when it holds Graft's INDEX.md (Question 29), so
// a stranger's own folder named graft is read.
const graftIndex = "INDEX.md"

type Lockfiles struct {
	Roots []string
	// GoPrivate is the comma-separated glob list GoPrivate returns (GOPRIVATE, GONOPROXY and
	// GONOSUMDB). Go modules matching it, or sharing an owner with any go.mod found under Roots,
	// are the user's own: never public.
	GoPrivate string
	// PipPrivateIndex (from PipPrivateIndex) says pip may install from somewhere other than
	// pypi.org, so no requirements*.txt package is public. uv.lock records each package's index
	// itself and is unaffected.
	PipPrivateIndex bool
	// UvPrivateIndex (from UvPrivateIndex) says uv is configured to use another index: uv pip
	// installs requirements*.txt files too, so none of their packages is public either.
	UvPrivateIndex bool
	// Npm is npm's registries from the environment and the user, global and built-in configs
	// (ReadLauncherConfig). Each package-lock.json also follows the .npmrc files in its own folder
	// and every folder above it (NpmrcUpFrom): a package they make private is never public.
	Npm NpmRegistries
}

func (Lockfiles) Name() string { return "lockfiles" }

func (l Lockfiles) Read(ctx context.Context) Result {
	res := newResult("lockfiles")
	res.Present = false
	merged := map[string]Item{}
	npmrc := map[string]NpmRegistries{} // NpmrcUpFrom per folder, read once per Read
	var ownGo []string                  // owner prefixes of every go.mod under the roots: the user's own modules
	unreadable := res.Skipped["unreadable path"]
	present, err := walkProjects(ctx, l.Roots, res.Skipped, func(path, rel, root string, d fs.DirEntry) error {
		if d.IsDir() {
			if skipDirs[d.Name()] || graftFolder(path, d) {
				return fs.SkipDir
			}
			return nil
		}
		if d.Name() == "go.mod" {
			if mod := goModulePath(path); mod != "" {
				ownGo = append(ownGo, ownerPrefix(mod))
			}
			return nil
		}
		l.readOne(path, d.Name(), root, &res, merged, npmrc)
		return nil
	})
	// A folder that could not be read may hold a lockfile: not examined (Question 42).
	res.Unread += res.Skipped["unreadable path"] - unreadable
	// A code folder with no lockfile in it is a PC without any, not a reader that found too few (R11).
	res.Present = present && (res.Units > 0 || res.Unread > 0 || err != nil)
	res.Empty = res.Units > 0 && res.Count == 0 && res.Unread == 0
	if err != nil {
		res.Err = "walking a project root: " + osCause(err).Error()
		return res
	}
	seen := map[string]bool{}
	for _, it := range merged {
		if it.Ecosystem == "Go" && it.Public && (hasAnyPrefix(it.Name, ownGo) || matchGoPrivate(l.GoPrivate, it.Name)) {
			it.Public = false
		}
		if k := it.ID + fmt.Sprint(it.Public); !seen[k] {
			seen[k] = true
			res.Items = append(res.Items, it)
		}
	}
	return res
}

// goModulePath reads the module path from a go.mod ("module github.com/x/y").
func goModulePath(file string) string {
	b, err := os.ReadFile(file)
	if err != nil {
		return ""
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 2 && f[0] == "module" {
			return strings.Trim(f[1], `"`)
		}
	}
	return ""
}

// ownerPrefix is "host/owner/" for "host/owner/repo/..." (everything that owner publishes), or
// the module path itself plus "/" when it has fewer elements.
func ownerPrefix(mod string) string {
	if e := strings.Split(mod, "/"); len(e) >= 3 {
		return e[0] + "/" + e[1] + "/"
	}
	return mod + "/"
}

func hasAnyPrefix(mod string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(mod+"/", p) {
			return true
		}
	}
	return false
}

// matchGoPrivate applies Go's GOPRIVATE rule: each comma-separated glob matches the module
// path's leading elements.
func matchGoPrivate(patterns, mod string) bool {
	elems := strings.Split(mod, "/")
	for _, pat := range strings.Split(patterns, ",") {
		pat = strings.TrimSpace(pat)
		if pat == "" {
			continue
		}
		n := strings.Count(pat, "/") + 1
		if len(elems) < n {
			continue
		}
		if ok, _ := pathpkg.Match(pat, strings.Join(elems[:n], "/")); ok {
			return true
		}
	}
	return false
}

// readOne reads one lockfile found under root (the project root the walk started from).
func (l Lockfiles) readOne(path, name, root string, res *Result, merged map[string]Item, npmrc map[string]NpmRegistries) {
	var parse func([]byte) ([]Item, int, error)
	switch {
	case name == "package-lock.json":
		parse = func(b []byte) ([]Item, int, error) {
			items, n, err := parseNpmLock(b)
			dir := filepath.Dir(path)
			reg, ok := npmrc[fileKey(dir)]
			if !ok {
				reg = l.Npm.Union(NpmrcUpFrom([]string{dir}, os.ReadFile))
				npmrc[fileKey(dir)] = reg
			}
			for i := range items {
				if items[i].Public && reg.Private(items[i].Name) {
					items[i].Public = false
					items[i].Extra = map[string]string{"private": "npm configuration"}
				}
			}
			return items, n, err
		}
	case name == "uv.lock":
		parse = parseUvLock
	case name == "Cargo.lock":
		parse = parseCargoLock
	case name == "go.sum":
		parse = parseGoSum
	case isRequirements(name):
		parse = func(b []byte) ([]Item, int, error) {
			items, n, unpinned, err := parseRequirements(b)
			res.Skipped["not pinned (not checkable)"] += unpinned
			// pip's or uv's own configuration, a sibling requirements file (Question 14), the
			// project's uv.toml, pyproject.toml or venv pip.ini, or an included file (Question 20).
			dir := filepath.Dir(path)
			if l.PipPrivateIndex || l.UvPrivateIndex || requirementsFolderPrivate(dir) ||
				ProjectIndexPrivate(dir, root, os.ReadFile) || requirementsIncludesPrivate(path, os.ReadFile) {
				for i := range items {
					items[i].Public = false
				}
			}
			return items, n, err
		}
	default:
		return
	}
	b, err := os.ReadFile(path)
	if err != nil {
		res.Skipped["unreadable lockfile"]++
		res.Unread++ // a lockfile locked by an install in progress is not "the package is gone"
		return
	}
	items, n, err := parse(b)
	if err != nil {
		res.Skipped["unparseable lockfile"]++
		res.Unread++
		return
	}
	res.Units++ // a lockfile parsed (Question 43)
	res.Count += n
	src, hidden := cleanText(path) // folder names are local text too
	for _, it := range items {
		it.Source = src
		it = markHidden(it, hidden)
		k := fmt.Sprintf("%s|%s|%s|%t", it.Ecosystem, it.Name, it.Version, it.Public)
		addCopy(merged, k, it)
	}
}

func pkg(eco, name, version string, public bool) Item {
	n, r1 := cleanText(name)
	v, r2 := cleanText(version)
	return markHidden(Item{Kind: KindPackage, Ecosystem: eco, Name: n, Version: v, Public: public, ID: eco + ":" + n + "@" + v}, r1, r2)
}

// npmDep1 is one package in a version 1 lockfile, with the packages installed inside it.
type npmDep1 struct {
	Version      string             `json:"version"`
	Resolved     string             `json:"resolved"`
	Dependencies map[string]npmDep1 `json:"dependencies"`
}

// npmTree adds a version 1 tree to items. A package under another name is "npm:<name>@<version>"; one from a
// folder, git or another registry is never public, as in the later versions.
func npmTree(items []Item, deps map[string]npmDep1) []Item {
	for name, d := range deps {
		v := d.Version
		if real, ok := strings.CutPrefix(v, "npm:"); ok {
			if i := strings.LastIndex(real, "@"); i > 0 {
				name, v = real[:i], real[i+1:]
			}
		}
		items = append(items, pkg("npm", name, v, strings.HasPrefix(d.Resolved, npmRegistry)))
		items = npmTree(items, d.Dependencies)
	}
	return items
}

const npmRegistry = "https://registry.npmjs.org/"

func parseNpmLock(b []byte) ([]Item, int, error) {
	var l struct {
		Name            string             `json:"name"`
		Version         string             `json:"version"`
		Dependencies    map[string]npmDep1 `json:"dependencies"`
		LockfileVersion int                `json:"lockfileVersion"`
		Packages        map[string]struct {
			Name     string `json:"name"`
			Version  string `json:"version"`
			Resolved string `json:"resolved"`
			Link     bool   `json:"link"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, 0, err
	}
	if l.LockfileVersion == 1 { // npm 6 and older
		var items []Item
		if l.Name != "" { // the project itself: never public
			items = append(items, pkg("npm", l.Name, l.Version, false))
		}
		items = npmTree(items, l.Dependencies)
		return items, len(items), nil
	}
	if l.LockfileVersion < 1 {
		return nil, 0, errors.New("no lockfileVersion")
	}
	if l.Packages == nil {
		return nil, 0, errors.New("no packages list")
	}
	var items []Item
	for path, p := range l.Packages {
		if path == "" { // the project itself: never public
			items = append(items, pkg("npm", p.Name, p.Version, false))
			continue
		}
		i := strings.LastIndex(path, "node_modules/")
		name := path // a workspace member ("apps/web"): part of the project, never public
		if i >= 0 {
			name = path[i+len("node_modules/"):]
		}
		if p.Name != "" {
			name = p.Name
		}
		public := i >= 0 && !p.Link && strings.HasPrefix(p.Resolved, npmRegistry)
		items = append(items, pkg("npm", name, p.Version, public))
	}
	return items, len(l.Packages), nil
}

var (
	tomlName    = regexp.MustCompile(`^name = "([^"]+)"`)
	tomlVersion = regexp.MustCompile(`^version = "([^"]+)"`)
	uvSource    = regexp.MustCompile(`^source = \{ (\w+) = "([^"]*)"`)
	cargoSource = regexp.MustCompile(`^source = "([^"]+)"`)
)

// tomlPackages reads the top-level name/version/source lines of each [[package]] block in a
// machine-written lock file (uv.lock, Cargo.lock). Lines inside nested tables are ignored.
func tomlPackages(b []byte) []map[string]string {
	var out []map[string]string
	var cur map[string]string
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "[[package]]":
			cur = map[string]string{}
			out = append(out, cur)
		case strings.HasPrefix(line, "["):
			cur = nil // a different table: stop capturing
		case cur != nil:
			if m := tomlName.FindStringSubmatch(line); m != nil {
				cur["name"] = m[1]
			} else if m := tomlVersion.FindStringSubmatch(line); m != nil {
				cur["version"] = m[1]
			} else if m := uvSource.FindStringSubmatch(line); m != nil {
				cur["source_kind"], cur["source"] = m[1], m[2]
			} else if m := cargoSource.FindStringSubmatch(line); m != nil {
				cur["source"] = m[1]
			}
		}
	}
	return out
}

func parseUvLock(b []byte) ([]Item, int, error) {
	pkgs := tomlPackages(b)
	if len(pkgs) == 0 {
		return nil, 0, errors.New("no [[package]] blocks")
	}
	var items []Item
	for _, p := range pkgs {
		public := p["source_kind"] == "registry" && p["source"] == "https://pypi.org/simple"
		items = append(items, pkg("PyPI", strings.ToLower(p["name"]), p["version"], public))
	}
	return items, len(pkgs), nil
}

func parseCargoLock(b []byte) ([]Item, int, error) {
	pkgs := tomlPackages(b)
	if len(pkgs) == 0 {
		return nil, 0, errors.New("no [[package]] blocks")
	}
	var items []Item
	for _, p := range pkgs {
		public := p["source"] == "registry+https://github.com/rust-lang/crates.io-index" ||
			p["source"] == "sparse+https://index.crates.io/"
		items = append(items, pkg("crates.io", p["name"], p["version"], public))
	}
	return items, len(pkgs), nil
}

var pinned = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*==\s*([A-Za-z0-9.!+_-]+)\s*$`)
var reqName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*`)

// parseRequirements keeps only exactly pinned lines (name==version). A file with an option that
// can make pip install from somewhere other than pypi.org (requirementsPrivate) makes every
// package in it private.
func parseRequirements(b []byte) ([]Item, int, int, error) {
	var items []Item
	n, unpinned := 0, 0
	public := !requirementsPrivate(b)
	b, ok := requirementsText(b)
	if !ok {
		return nil, 0, 0, errors.New("UTF-32 text is not read")
	}
	lines, err := requirementLines(b)
	for _, raw := range lines {
		line := requirementLine(raw)
		if line == "" || strings.HasPrefix(line, "-") { // an option: requirementsPrivate read it
			continue
		}
		if loc := hashOption.FindStringIndex(line); loc != nil { // pip-compile's "--hash=" pins
			line = strings.TrimSpace(line[:loc[0]])
		}
		if m := pinned.FindStringSubmatch(line); m != nil {
			n++
			items = append(items, pkg("PyPI", strings.ToLower(m[1]), m[3], public))
			continue
		}
		if reqName.MatchString(line) {
			unpinned++
		}
	}
	return items, n, unpinned, err
}

// hashOption is a requirement's per-line --hash option: it and everything after it is dropped
// before the pin is matched.
var hashOption = regexp.MustCompile(`\s--hash[=\s]`)

// continuationComment is pip's COMMENT_RE: a line holding a comment never continues.
var continuationComment = regexp.MustCompile(`(^|\s)#`)

// requirementLines splits requirements text into pip's logical lines: a line ending in "\"
// (and holding no comment) continues on the next one, as pip joins them before reading.
func requirementLines(text []byte) ([]string, error) {
	var out []string
	var cur strings.Builder
	open := false
	sc := bufio.NewScanner(bytes.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSuffix(sc.Text(), "\r")
		if strings.HasSuffix(line, `\`) && !continuationComment.MatchString(line) {
			cur.WriteString(strings.TrimSuffix(line, `\`))
			open = true
			continue
		}
		if open {
			cur.WriteString(line)
			out = append(out, cur.String())
			cur.Reset()
			open = false
			continue
		}
		out = append(out, line)
	}
	if open {
		out = append(out, cur.String())
	}
	return out, sc.Err()
}

// requirementsPrivate: an option line can make pip install from somewhere other than pypi.org
// (pipOptionPrivate: --extra-index-url, --find-links, --trusted-host, or an --index-url whose
// host is not exactly pypi.org), an option split over lines with "\" too. A file that cannot be
// scanned to its end, or not decoded, counts as private.
func requirementsPrivate(b []byte) bool {
	text, ok := requirementsText(b)
	if !ok { // not decoded: never guess public
		return true
	}
	lines, err := requirementLines(text)
	for _, raw := range lines {
		if line := requirementLine(raw); strings.HasPrefix(line, "-") && pipOptionPrivate(requirementOption(line)) {
			return true
		}
	}
	return err != nil
}

// requirementsText is a requirements file as pip reads it (plan re-review): pip strips a UTF-8
// byte-order mark and decodes a file that starts with a UTF-16 one (Windows PowerShell 5.1's
// "pip freeze > requirements.txt" writes UTF-16LE). ok is false for UTF-32, which is not read.
func requirementsText(b []byte) (text []byte, ok bool) {
	switch {
	case bytes.HasPrefix(b, []byte{0xFF, 0xFE, 0, 0}), bytes.HasPrefix(b, []byte{0, 0, 0xFE, 0xFF}):
		return nil, false
	case bytes.HasPrefix(b, []byte{0xFF, 0xFE}):
		return utf16Text(b[2:], binary.LittleEndian), true
	case bytes.HasPrefix(b, []byte{0xFE, 0xFF}):
		return utf16Text(b[2:], binary.BigEndian), true
	}
	return bytes.TrimPrefix(b, utf8BOM), true
}

func utf16Text(b []byte, order binary.ByteOrder) []byte {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = order.Uint16(b[2*i:])
	}
	return []byte(string(utf16.Decode(u)))
}

// requirementLine is one requirements-file line without its comment and environment marker.
func requirementLine(s string) string {
	line := strings.TrimSpace(s)
	if i := strings.Index(line, "#"); i >= 0 {
		line = strings.TrimSpace(line[:i])
	}
	if i := strings.Index(line, ";"); i >= 0 {
		line = strings.TrimSpace(line[:i])
	}
	return line
}

func isRequirements(name string) bool {
	return strings.HasPrefix(name, "requirements") && strings.HasSuffix(name, ".txt")
}

// requirementsFolderPrivate (Question 14): pip applies an index option to the files a
// requirements file includes with -r, so one requirements*.txt in dir naming a private index
// makes every requirements*.txt there private. A folder or a sibling that cannot be read counts
// as private: never guess public.
func requirementsFolderPrivate(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return true
	}
	for _, e := range entries {
		if e.IsDir() || !isRequirements(e.Name()) {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil || requirementsPrivate(b) {
			return true
		}
	}
	return false
}

func parseGoSum(b []byte) ([]Item, int, error) {
	var items []Item
	seen := map[string]bool{}
	known, other := false, false
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		known, other = known || len(f) == 3, other || len(f) != 0 && len(f) != 3
		if len(f) != 3 || strings.HasSuffix(f[1], "/go.mod") {
			continue
		}
		k := f[0] + "@" + f[1]
		if seen[k] {
			continue
		}
		seen[k] = true
		items = append(items, pkg("Go", f[0], f[1], true))
	}
	if other && !known {
		return nil, 0, errors.New("no go.sum lines")
	}
	return items, len(items), sc.Err()
}
