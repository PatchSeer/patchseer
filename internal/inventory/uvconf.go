package inventory

import (
	"bufio"
	"bytes"
	"errors"
	"io/fs"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
)

// UvPrivateIndex reports whether uv is configured to install from somewhere other than pypi.org
// (Question 20): UV_INDEX_URL or UV_DEFAULT_INDEX whose host is not exactly pypi.org; any
// UV_INDEX, UV_EXTRA_INDEX_URL, UV_FIND_LINKS, UV_NO_INDEX or UV_INSECURE_HOST; or a uv.toml that
// names another index: UV_CONFIG_FILE, %APPDATA%\uv\uv.toml, %XDG_CONFIG_HOME%\uv\uv.toml and
// %PROGRAMDATA%\uv\uv.toml, all of them (the user and system files are read even when
// UV_CONFIG_FILE is set: fail closed). One that exists but cannot be read counts as private.
func UvPrivateIndex(m Machine) bool {
	for _, k := range []string{"UV_INDEX_URL", "UV_DEFAULT_INDEX"} {
		if v := m.Getenv(k); v != "" && !pypiHost(v) {
			return true
		}
	}
	for _, k := range []string{"UV_INDEX", "UV_EXTRA_INDEX_URL", "UV_FIND_LINKS", "UV_NO_INDEX", "UV_INSECURE_HOST"} {
		if m.Getenv(k) != "" {
			return true
		}
	}
	var files []string
	if f := m.Getenv("UV_CONFIG_FILE"); f != "" {
		files = append(files, f)
	}
	for _, env := range []string{"APPDATA", "XDG_CONFIG_HOME", "PROGRAMDATA"} {
		if dir := m.Getenv(env); dir != "" {
			files = append(files, filepath.Join(dir, "uv", "uv.toml"))
		}
	}
	for _, f := range files {
		b, err := m.ReadFile(f)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil || uvConfigPrivate(b, false) {
			return true
		}
	}
	return false
}

// uvIndexKeys are the uv settings that can make uv install from somewhere other than pypi.org.
// index-url is private unless its host is exactly pypi.org; the others whatever their value.
var uvIndexKeys = map[string]bool{
	"index": true, "index-url": true, "extra-index-url": true, "find-links": true, "no-index": true,
	"default-index": true, "allow-insecure-host": true, "trusted-host": true,
}

// uvInlineIndexKey finds one of uvIndexKeys inside an inline table ("pip = { index-url = ... }").
var uvInlineIndexKey = regexp.MustCompile(`(?i)(^|[{,\s])"?(index|index-url|extra-index-url|find-links|no-index|default-index|allow-insecure-host|trusted-host)"?\s*=`)

// uvConfigPrivate reads a uv.toml (every table counts: [pip] as much as the top level) or, with
// pyproject, a pyproject.toml (only tables named tool.uv or starting tool.uv., and top-level
// dotted tool.uv. keys), line by line: a [[index]] or [[tool.uv.index]] table, or one of
// uvIndexKeys, makes it private. Values are looked at only for index-url's host, and for the key
// names inside an inline table.
func uvConfigPrivate(b []byte, pyproject bool) bool {
	table := ""
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		if strings.HasPrefix(line, "[") {
			array := strings.HasPrefix(line, "[[")
			table = tomlKey(strings.Trim(strings.SplitN(line, "]", 2)[0], "[ \t"))
			if array && ((!pyproject && table == "index") || (pyproject && table == "tool.uv.index")) {
				return true
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		full := tomlKey(k)
		if table != "" {
			full = table + "." + full
		}
		if pyproject {
			if full == "tool.uv" { // tool.uv = { ... }: an inline table
				if uvInlineIndexKey.MatchString(v) {
					return true
				}
				continue
			}
			if !strings.HasPrefix(full, "tool.uv.") {
				continue
			}
		}
		parts := strings.Split(full, ".")
		if uvKeyPrivate(parts[len(parts)-1], v) {
			return true
		}
		if strings.HasPrefix(strings.TrimSpace(v), "{") && uvInlineIndexKey.MatchString(v) {
			return true
		}
	}
	return sc.Err() != nil // a line longer than any real config: never guess public
}

func uvKeyPrivate(key, value string) bool {
	if !uvIndexKeys[key] {
		return false
	}
	if key == "index-url" {
		return !pypiHost(unquote(value))
	}
	return true
}

// tomlKey lower-cases a TOML key or table name and removes the quotes and spaces around its
// dotted parts ("tool . \"uv\"" is tool.uv).
func tomlKey(k string) string {
	parts := strings.Split(k, ".")
	for i, p := range parts {
		parts[i] = strings.ToLower(unquote(strings.TrimSpace(p)))
	}
	return strings.Join(parts, ".")
}

// ProjectIndexPrivate reads a project's own index configuration, from dir up to and including
// root (or the volume root, whichever comes first): uv.toml and pyproject.toml in every folder
// (uvConfigPrivate), and .venv\pip.ini and venv\pip.ini beside them (pip in that environment
// reads them, whichever folder below it is run in). A file that exists but cannot be read counts as private.
func ProjectIndexPrivate(dir, root string, readFile func(string) ([]byte, error)) bool {
	check := func(p string, private func([]byte) bool) bool {
		b, err := readFile(p)
		if errors.Is(err, fs.ErrNotExist) {
			return false
		}
		return err != nil || private(b)
	}
	dir = filepath.Clean(dir)
	stop := ""
	if root != "" {
		stop = fileKey(root)
	}
	for d := dir; ; {
		if check(filepath.Join(d, ".venv", "pip.ini"), pipConfigPrivate) || check(filepath.Join(d, "venv", "pip.ini"), pipConfigPrivate) ||
			check(filepath.Join(d, "uv.toml"), func(b []byte) bool { return uvConfigPrivate(b, false) }) ||
			check(filepath.Join(d, "pyproject.toml"), func(b []byte) bool { return uvConfigPrivate(b, true) }) {
			return true
		}
		parent := filepath.Dir(d)
		if fileKey(d) == stop || parent == d {
			return false
		}
		d = parent
	}
}

// volumeRoot is the root of the volume p is on ("C:\").
func volumeRoot(p string) string {
	return filepath.VolumeName(filepath.Clean(p)) + string(filepath.Separator)
}

const maxIncludeDepth = 5

// requirementsIncludesPrivate follows a requirements file's includes (-r, --requirement, -c,
// --constraint; a long option by any prefix, as pip's optparse reads it, an ambiguous one counting
// as an include) to depth 5, relative to the including file's folder, with a visited set. An
// include that is a URL, names a variable, cannot be read or goes deeper than 5 makes the file
// private; so does any included file with an index option (requirementsPrivate).
func requirementsIncludesPrivate(path string, readFile func(string) ([]byte, error)) bool {
	visited := map[string]bool{fileKey(path): true}
	return includesPrivate(path, 0, visited, readFile)
}

func includesPrivate(path string, depth int, visited map[string]bool, readFile func(string) ([]byte, error)) bool {
	b, err := readFile(path)
	if err != nil {
		return true
	}
	if requirementsPrivate(b) {
		return true
	}
	text, ok := requirementsText(b)
	if !ok {
		return true
	}
	lines, err := requirementLines(text)
	if err != nil {
		return true
	}
	for _, raw := range lines {
		line := requirementLine(raw)
		if !strings.HasPrefix(line, "-") {
			continue
		}
		name, value := requirementOption(line)
		n := name // a short option keeps its case: -C is not -c
		if strings.HasPrefix(line, "--") {
			n = strings.ToLower(name)
		}
		if n == "" || !(strings.HasPrefix("requirement", n) || strings.HasPrefix("constraint", n)) {
			continue
		}
		value = unquote(value)
		if value == "" || strings.Contains(value, "$") {
			return true // no file named, or one pip finds through a variable: never guess public
		}
		if u, err := url.Parse(value); err == nil && len(u.Scheme) > 1 { // a URL (a drive letter is one character)
			return true
		}
		p := value
		if !filepath.IsAbs(p) {
			p = filepath.Join(filepath.Dir(path), p)
		}
		if remotePath(value) || remotePath(p) { // a \\host path or a mapped network drive (Question 57)
			return true // a network share is never opened (it sends the user's credentials): private
		}
		if visited[fileKey(p)] {
			continue
		}
		if depth+1 > maxIncludeDepth {
			return true
		}
		visited[fileKey(p)] = true
		if includesPrivate(p, depth+1, visited, readFile) {
			return true
		}
	}
	return false
}
