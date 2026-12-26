package inventory

import (
	"bufio"
	"bytes"
	"errors"
	"io/fs"
	"net/url"
	"path/filepath"
	"strings"
)

// NpmRegistries is what npm-style configuration says about where packages come from: All when
// the default registry is not the public one (every package is then private), and the scopes
// (lower-case, with the "@") whose registry is not the public one (Question 20). Nothing else of a
// configuration file is kept.
type NpmRegistries struct {
	All    bool
	Scopes map[string]bool
}

// Private reports whether a package of this name may come from a registry other than the public
// one.
func (r NpmRegistries) Private(pkg string) bool {
	if r.All {
		return true
	}
	if !strings.HasPrefix(pkg, "@") {
		return false
	}
	scope, _, _ := strings.Cut(pkg, "/")
	return r.Scopes[strings.ToLower(scope)]
}

// Union is private wherever either is.
func (r NpmRegistries) Union(o NpmRegistries) NpmRegistries {
	out := NpmRegistries{All: r.All || o.All}
	for _, m := range []map[string]bool{r.Scopes, o.Scopes} {
		for s, v := range m {
			if v {
				if out.Scopes == nil {
					out.Scopes = map[string]bool{}
				}
				out.Scopes[s] = true
			}
		}
	}
	return out
}

func (r *NpmRegistries) scope(s string) {
	if r.Scopes == nil {
		r.Scopes = map[string]bool{}
	}
	r.Scopes[strings.ToLower(s)] = true
}

// LauncherConfig is where each MCP launcher installs from, read once per run from configuration
// files and variables (ReadLauncherConfig). Bun and Pnpm include Npm: both read npm's settings too.
type LauncherConfig struct {
	Npm, Bun, Pnpm NpmRegistries
	Pip            bool // pip's own configuration (PipPrivateIndex): pipx follows it
	Uv             bool // uv's own configuration (UvPrivateIndex): uvx follows it
	// NpmGlobal are the folders npm may install global packages into: a package npm link put there is
	// the user's own. npm's configured prefix, Windows' usual one, and the one beside the npm program
	// (its default where no installer set one).
	NpmGlobal []string
}

// ReadLauncherConfig reads npm's configuration in npm's own order (the environment, the user
// config, the global config, the built-in config beside npm), then bun's and pnpm's own, and pip's
// (PipPrivateIndex). A file that exists but cannot be read makes everything it governs private.
func ReadLauncherConfig(m Machine) LauncherConfig {
	env := npmEnv(m.Environ())
	var npm NpmRegistries
	for k, v := range env {
		switch {
		case k == "npm_config_registry":
			if !publicNpmRegistry(v) {
				npm.All = true
			}
		case npmScopeRegistryKey.MatchString(k):
			if !publicNpmRegistry(v) {
				npm.scope(strings.TrimSuffix(strings.TrimPrefix(k, "npm_config_"), ":registry"))
			}
		}
	}
	read := func(path string) (NpmRegistries, string) {
		if path == "" {
			return NpmRegistries{}, ""
		}
		b, err := m.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			return NpmRegistries{}, ""
		}
		if err != nil {
			return NpmRegistries{All: true}, "" // a config npm may read but this program cannot: never guess public
		}
		return npmrcPrivate(b)
	}
	// The user config.
	user := env["npm_config_userconfig"]
	if user == "" && m.Getenv("USERPROFILE") != "" {
		user = filepath.Join(m.Getenv("USERPROFILE"), ".npmrc")
	}
	r, userPrefix := read(user)
	npm = npm.Union(r)
	// The global config, at <prefix>\etc\npmrc.
	usual := ""
	if m.Getenv("APPDATA") != "" {
		usual = filepath.Join(m.Getenv("APPDATA"), "npm")
	}
	prefix := env["npm_config_prefix"]
	if prefix == "" {
		prefix = userPrefix
	}
	if prefix == "" {
		prefix = usual
	}
	var npmGlobal []string
	global := env["npm_config_globalconfig"]
	switch {
	case prefix == "":
	case !filepath.IsAbs(prefix): // "${APPDATA}\npm" or a relative folder: where npm looks is not known
		npm.All = true
	default:
		npmGlobal = append(npmGlobal, filepath.Join(prefix, "node_modules"))
		if global == "" {
			global = filepath.Join(prefix, "etc", "npmrc")
		}
	}
	if usual != "" && usual != prefix {
		npmGlobal = append(npmGlobal, filepath.Join(usual, "node_modules"))
	}
	r, _ = read(global)
	npm = npm.Union(r)
	// The built-in config, in the npm package beside the npm program (its prefix line is npm's
	// own default and is ignored).
	if m.LookPath != nil {
		if exe, err := m.LookPath("npm"); err == nil {
			r, _ = read(filepath.Join(filepath.Dir(exe), "node_modules", "npm", "npmrc"))
			npm = npm.Union(r)
			npmGlobal = append(npmGlobal, filepath.Join(filepath.Dir(exe), "node_modules"))
		}
	}

	bun := npm
	if v := m.Getenv("BUN_CONFIG_REGISTRY"); v != "" && !publicNpmRegistry(v) {
		bun.All = true
	}
	for _, dir := range []string{m.Getenv("USERPROFILE"), m.Getenv("XDG_CONFIG_HOME")} {
		if dir == "" {
			continue
		}
		b, err := m.ReadFile(filepath.Join(dir, ".bunfig.toml"))
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			bun.All = true
		default:
			bun = bun.Union(bunfigPrivate(b))
		}
	}

	pnpm := npm
	if local := m.Getenv("LOCALAPPDATA"); local != "" {
		r, _ = read(filepath.Join(local, "pnpm", "config", "rc"))
		pnpm = pnpm.Union(r)
	}
	return LauncherConfig{Npm: npm, Bun: bun, Pnpm: pnpm, Pip: PipPrivateIndex(m.Getenv, m.ReadFile), Uv: UvPrivateIndex(m), NpmGlobal: npmGlobal}
}

// npmEnv returns the npm_config_* variables, their names read as npm reads them: any case, "-"
// as "_". Other variables are not kept.
func npmEnv(environ []string) map[string]string {
	out := map[string]string{}
	for _, kv := range environ {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			continue
		}
		k = strings.ReplaceAll(strings.ToLower(k), "-", "_")
		if strings.HasPrefix(k, "npm_config_") {
			out[k] = v
		}
	}
	return out
}

// npmrcPrivate reads an .npmrc-style ini file for the keys registry, @<scope>:registry and prefix
// only: ";" and "#" comments, "[section]" lines skipped (keys under them still count), keys in any
// case, one pair of surrounding quotes stripped. Every other key (auth lines among them) is
// skipped by its name, without its value being looked at.
func npmrcPrivate(b []byte) (r NpmRegistries, prefix string) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == ';' || line[0] == '#' || line[0] == '[' {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		switch {
		case k == "registry":
			if !publicNpmRegistry(unquote(v)) {
				r.All = true
			}
		case strings.HasPrefix(k, "@") && strings.HasSuffix(k, ":registry") && len(k) > len("@:registry"):
			if !publicNpmRegistry(unquote(v)) {
				r.scope(strings.TrimSuffix(k, ":registry"))
			}
		case k == "prefix":
			prefix = unquote(v)
		}
	}
	if sc.Err() != nil { // a line longer than npm itself would write: never guess public
		r.All = true
	}
	return r, prefix
}

func unquote(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		v = v[1 : len(v)-1]
	}
	return v
}

// publicNpmRegistry: the value parses as https://registry.npmjs.org with an empty path or "/", no
// user part, no port and no query. A mirror, http://, ${VAR} or a look-alike host is not public
// (registry mirrors stay deferred: 3a deviation 13).
func publicNpmRegistry(v string) bool {
	u, err := url.Parse(strings.TrimSpace(v))
	return err == nil && u.Scheme == "https" && u.User == nil && strings.EqualFold(u.Host, "registry.npmjs.org") &&
		(u.Path == "" || u.Path == "/") && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.Opaque == ""
}

// NpmrcUpFrom reads the .npmrc in each folder and in every folder above it, up to the volume root
// (npm reads the one at its local prefix; reading every ancestor fails closed). A folder on a
// network share is never opened (opening one sends the user's credentials), so it makes every
// package private, as an .npmrc that exists but cannot be read does.
func NpmrcUpFrom(dirs []string, readFile func(string) ([]byte, error)) NpmRegistries {
	var out NpmRegistries
	seen := map[string]bool{}
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		if strings.HasPrefix(dir, `\\`) || strings.HasPrefix(dir, "//") {
			out.All = true // a share is never opened (it sends credentials): what its .npmrc says is not known
			continue
		}
		for d := filepath.Clean(dir); ; {
			if !seen[fileKey(d)] {
				seen[fileKey(d)] = true
				b, err := readFile(filepath.Join(d, ".npmrc"))
				switch {
				case errors.Is(err, fs.ErrNotExist):
				case err != nil:
					out.All = true
				default:
					r, _ := npmrcPrivate(b)
					out = out.Union(r)
				}
			}
			parent := filepath.Dir(d)
			if parent == d {
				break
			}
			d = parent
		}
	}
	return out
}

// bunfigPrivate reads a .bunfig.toml for its registries only: any "registry" key (a string or a
// table, its value never read) or [...registry] table makes every bunx package private; a key
// under [install.scopes], or an [install.scopes.<name>] table, makes that scope private.
func bunfigPrivate(b []byte) NpmRegistries {
	var r NpmRegistries
	section := ""
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		if line[0] == '[' {
			section = strings.ToLower(strings.Trim(line, "[] \t"))
			parts := strings.Split(section, ".")
			switch {
			case parts[len(parts)-1] == "registry":
				r.All = true
			case strings.HasPrefix(section, "install.scopes."):
				r.scope(bunScope(strings.TrimPrefix(section, "install.scopes.")))
			}
			continue
		}
		k, _, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.ToLower(unquote(k))
		switch {
		case k == "registry" || strings.HasSuffix(k, ".registry"):
			r.All = true
		case section == "install.scopes":
			r.scope(bunScope(k))
		}
	}
	if sc.Err() != nil {
		r.All = true
	}
	return r
}

// bunScope: bun writes a scope with or without its "@".
func bunScope(s string) string {
	s = unquote(s)
	if !strings.HasPrefix(s, "@") {
		s = "@" + s
	}
	return s
}
