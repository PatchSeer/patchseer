package inventory

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Where an installed package came from, when it was named only at the install (R7, 2026-12-25): pipx and
// uv write it into the environment, and a Python reads the pip.ini in its own folder. Every rule fails
// closed: a file that is missing where the tool always writes one, unreadable or not understood makes the
// environment private.

// ownPipPrivate: the pip.ini in a Python's or an environment's own folder names another index.
func ownPipPrivate(dir string, readFile func(string) ([]byte, error)) bool {
	b, err := readFile(filepath.Join(dir, "pip.ini"))
	if errors.Is(err, fs.ErrNotExist) {
		return false
	}
	return err != nil || pipConfigPrivate(b)
}

// OwnPipPrivate is ownPipPrivate for any of the registered Pythons' folders. One on a network share is
// never opened, so what it says is not known: private.
func OwnPipPrivate(dirs []string, remote func(string) bool, readFile func(string) ([]byte, error)) bool {
	if remote == nil {
		remote = remotePath
	}
	for _, d := range dirs {
		if remote(d) || ownPipPrivate(d, readFile) {
			return true
		}
	}
	return false
}

// pipxPrivate reads the pipx_metadata.json of one pipx environment: the pip options of its main and its
// injected packages, kept there by pipx. uvPrivate is uv's own configuration, which counts when uv was
// the installer. A lock file's index is not in it.
func pipxPrivate(venv string, uvPrivate bool, readFile func(string) ([]byte, error)) bool {
	b, err := readFile(filepath.Join(venv, "pipx_metadata.json"))
	if err != nil {
		return true
	}
	type pkgInfo struct {
		PipArgs  []string `json:"pip_args"`
		LockFile any      `json:"lock_file"`
	}
	var m struct {
		Backend  string             `json:"backend"`
		Main     *pkgInfo           `json:"main_package"`
		Injected map[string]pkgInfo `json:"injected_packages"`
	}
	if json.Unmarshal(b, &m) != nil || m.Main == nil {
		return true
	}
	if m.Backend != "" && m.Backend != "pip" && (m.Backend != "uv" || uvPrivate) {
		return true
	}
	for _, p := range m.Injected {
		if p.LockFile != nil || pipArgsPrivate(p.PipArgs) {
			return true
		}
	}
	return m.Main.LockFile != nil || pipArgsPrivate(m.Main.PipArgs)
}

// pipArgsPrivate judges a pip command line's options: "--index-url X", "--index-url=X", "-i X" and "-iX".
// One text can hold several, and quotes: each word is judged without them.
func pipArgsPrivate(args []string) bool {
	args = strings.Fields(strings.NewReplacer(`"`, " ", "'", " ").Replace(strings.Join(args, " ")))
	for i, a := range args {
		if !strings.HasPrefix(a, "-") {
			continue
		}
		name, value := requirementOption(a)
		if value == "" && i+1 < len(args) {
			value = args[i+1]
		}
		if pipOptionPrivate(name, value) {
			return true
		}
	}
	return false
}

// uvPlainLine is a TOML line that is one key and one text: uvConfigPrivate has judged it.
var uvPlainLine = regexp.MustCompile(`^[A-Za-z0-9_-]+\s*=\s*"[^"]*"$`)

// uvReceiptPrivate reads the uv-receipt.toml of one uv tool: the options it was installed with
// ([tool.options]) and an index of a requirement's own, inside "requirements = [{ ... }]". uv writes them
// (crates/uv-tool/src/tool.rs, read 2026-12-25).
func uvReceiptPrivate(tool string, readFile func(string) ([]byte, error)) bool {
	b, err := readFile(filepath.Join(tool, "uv-receipt.toml"))
	if err != nil || uvConfigPrivate(b, false) {
		return true
	}
	receipt := false
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		receipt = receipt || line == "[tool]"
		if !uvPlainLine.MatchString(line) && uvInlineIndexKey.MatchString(line) {
			return true
		}
	}
	return !receipt
}

// applyNpmLinks makes private every npx server whose package npm link put in a global folder: npx runs
// that one, the user's own, and its name must not be asked about.
func (m MCPServers) applyNpmLinks(items []Item) {
	for i := range items {
		it := &items[i]
		if it.Kind != KindMCPServer || !it.Public || it.Extra["launcher"] != "npx" || it.Extra["package"] == "" {
			continue
		}
		for _, dir := range m.Launchers.NpmGlobal {
			if m.remote(dir) || linkOrUnknown(filepath.Join(dir, filepath.FromSlash(it.Extra["package"]))) {
				it.Public = false
				it.Extra["private"] = "npm link"
				break
			}
		}
	}
}

// linkOrUnknown: p is a link or a junction, or is there and cannot be looked at.
func linkOrUnknown(p string) bool {
	fi, err := os.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return false
	}
	return err != nil || fi.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0
}

// KeepPrivate makes private every server that uvx, pipx, npx, bunx or pnpx runs, and every package beside
// one, whose name another reader found private: installed from a private index, or a project's own. What
// the launcher runs is then that package, or may be, so its name must not be asked about. It needs every
// reader's items, so it runs after them all (final review, 2026-12-25).
func KeepPrivate(items []Item) []Item {
	private := map[string]bool{}
	for _, it := range items {
		if it.Kind == KindPackage && !it.Public && it.Extra["launcher"] == "" {
			private[it.Ecosystem+":"+packageKey(it.Ecosystem, it.Name)] = true
		}
	}
	for i := range items {
		it := &items[i]
		name := it.Extra["package"]
		if it.Kind == KindPackage {
			name = it.Name
		}
		if it.Extra["launcher"] == "" || !it.Public || !private[it.Ecosystem+":"+packageKey(it.Ecosystem, name)] {
			continue
		}
		it.Public = false
		it.Extra["private"] = "a private package on this PC"
	}
	return items
}

// packageKey is the name as its registry compares it.
func packageKey(ecosystem, name string) string {
	if ecosystem == "PyPI" {
		return pypiName(name)
	}
	return name
}
