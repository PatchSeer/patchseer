package inventory

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakeMachine: env names compare case-insensitively (as on Windows); files by cleaned path; broken
// paths exist but cannot be read.
func fakeMachine(env map[string]string, files map[string]string, broken ...string) Machine {
	return Machine{
		Getenv: func(k string) string {
			for ek, v := range env {
				if strings.EqualFold(ek, k) {
					return v
				}
			}
			return ""
		},
		Environ: func() []string {
			var out []string
			for k, v := range env {
				out = append(out, k+"="+v)
			}
			return out
		},
		ReadFile: func(p string) ([]byte, error) {
			for _, b := range broken {
				if filepath.Clean(b) == filepath.Clean(p) {
					return nil, fs.ErrPermission
				}
			}
			if s, ok := files[filepath.Clean(p)]; ok {
				return []byte(s), nil
			}
			return nil, fs.ErrNotExist
		},
		LookPath: func(name string) (string, error) {
			if p := env["NPM_PATH_FOR_TEST"]; p != "" && name == "npm" {
				return p, nil
			}
			return "", exec.ErrNotFound
		},
	}
}

func TestNpmrcPrivateRules(t *testing.T) {
	cases := []struct {
		text   string
		all    bool
		scopes string
	}{
		{"registry=https://registry.npmjs.org/", false, ""},
		{`registry = "https://registry.npmjs.org"`, false, ""},
		{"registry=https://npm.corp.example/", true, ""},
		{"registry=https://registry.npmjs.org.corp.example/", true, ""},
		{"registry=https://user:pw@registry.npmjs.org/", true, ""},
		{"registry=http://registry.npmjs.org/", true, ""},
		{"registry=https://registry.npmjs.org:8443/", true, ""},
		{"registry=${NPM_REGISTRY}", true, ""},
		{"REGISTRY=https://npm.corp.example/", true, ""},
		{"[global]\nregistry=https://npm.corp.example/", true, ""},
		{"; registry=https://npm.corp.example/\n# registry=https://npm.corp.example/", false, ""},
		{"@acme:registry=https://npm.acme.example/", false, "@acme"},
		{"@ACME:registry=https://npm.acme.example/", false, "@acme"},
		{"@acme:registry=https://registry.npmjs.org/", false, ""},
		{"//npm.corp.example/:_authToken=abc\nalways-auth=true", false, ""},
	}
	for _, c := range cases {
		r, _ := npmrcPrivate([]byte(c.text))
		var scopes []string
		for s := range r.Scopes {
			scopes = append(scopes, s)
		}
		if r.All != c.all || strings.Join(scopes, ",") != c.scopes {
			t.Errorf("%q: all %v scopes %v, want %v %q", c.text, r.All, scopes, c.all, c.scopes)
		}
	}
}

// Hard rule 3: auth lines are never parsed or kept; nothing of a config file leaves but the decision.
// The fake values are low-entropy on purpose: a realistic-looking token here is (rightly) blocked by
// the pre-commit gitleaks scan, as it was when this plan was committed.
func TestNpmrcNeverKeepsSecrets(t *testing.T) {
	r, prefix := npmrcPrivate([]byte("//npm.corp.example/:_authToken=fakefakefake\n_auth=zzzzzzzz\nregistry=https://npm.corp.example/"))
	got := fmt.Sprintf("%+v %q", r, prefix)
	for _, s := range []string{"fakefakefake", "zzzzzzzz", "npm.corp.example"} {
		if strings.Contains(got, s) {
			t.Fatalf("%q kept: %s", s, got)
		}
	}
}

func TestNpmRegistriesPrivate(t *testing.T) {
	r := NpmRegistries{Scopes: map[string]bool{"@acme": true}}
	if !r.Private("@acme/x") || !r.Private("@ACME/x") || r.Private("@other/x") || r.Private("lodash") {
		t.Fatal("scoped rule wrong")
	}
	if !(NpmRegistries{All: true}).Private("lodash") {
		t.Fatal("All must make every package private")
	}
}

func TestReadLauncherConfigSources(t *testing.T) {
	home, appdata, local := filepath.Join(t.TempDir(), "home"), filepath.Join(t.TempDir(), "roaming"), filepath.Join(t.TempDir(), "local")
	base := map[string]string{"USERPROFILE": home, "APPDATA": appdata, "LOCALAPPDATA": local}
	with := func(extra map[string]string) map[string]string {
		m := map[string]string{}
		for k, v := range base {
			m[k] = v
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	corp := "registry=https://npm.corp.example/"
	nodejs := filepath.Join(t.TempDir(), "nodejs")
	cases := []struct {
		name           string
		env            map[string]string
		files          map[string]string
		broken         []string
		npm, bun, pnpm bool
		scope          string
	}{
		{"nothing configured", base, nil, nil, false, false, false, ""},
		{"user .npmrc", base, map[string]string{filepath.Join(home, ".npmrc"): corp}, nil, true, true, true, ""},
		{"userconfig variable", with(map[string]string{"NPM_CONFIG_USERCONFIG": filepath.Join(home, "other.npmrc")}),
			map[string]string{filepath.Join(home, "other.npmrc"): "@acme:registry=https://npm.acme.example/"}, nil, false, false, false, "@acme"},
		{"registry variable", with(map[string]string{"npm_config_registry": "https://npm.corp.example/"}), nil, nil, true, true, true, ""},
		{"scoped variable", with(map[string]string{"NPM_CONFIG_@acme:registry": "https://npm.acme.example/"}), nil, nil, false, false, false, "@acme"},
		{"global config, default prefix", base, map[string]string{filepath.Join(appdata, "npm", "etc", "npmrc"): corp}, nil, true, true, true, ""},
		{"global config, prefix variable", with(map[string]string{"NPM_CONFIG_PREFIX": filepath.Join(local, "p")}),
			map[string]string{filepath.Join(local, "p", "etc", "npmrc"): corp}, nil, true, true, true, ""},
		{"global config, prefix in user config", base, map[string]string{filepath.Join(home, ".npmrc"): "prefix=" + filepath.Join(local, "q"),
			filepath.Join(local, "q", "etc", "npmrc"): corp}, nil, true, true, true, ""},
		{"globalconfig variable", with(map[string]string{"npm_config_globalconfig": filepath.Join(local, "g")}),
			map[string]string{filepath.Join(local, "g"): corp}, nil, true, true, true, ""},
		{"built-in config beside npm", with(map[string]string{"NPM_PATH_FOR_TEST": filepath.Join(nodejs, "npm.cmd")}),
			map[string]string{filepath.Join(nodejs, "node_modules", "npm", "npmrc"): corp}, nil, true, true, true, ""},
		{"unreadable user .npmrc", base, nil, []string{filepath.Join(home, ".npmrc")}, true, true, true, ""},
		{"bunfig registry", base, map[string]string{filepath.Join(home, ".bunfig.toml"): "[install]\nregistry = \"https://npm.corp.example/\""}, nil, false, true, false, ""},
		{"bun variable", with(map[string]string{"BUN_CONFIG_REGISTRY": "https://npm.corp.example/"}), nil, nil, false, true, false, ""},
		{"pnpm rc", base, map[string]string{filepath.Join(local, "pnpm", "config", "rc"): corp}, nil, false, false, true, ""},
	}
	for _, c := range cases {
		cfg := ReadLauncherConfig(fakeMachine(c.env, c.files, c.broken...))
		_, scoped := cfg.Npm.Scopes[c.scope]
		if cfg.Npm.All != c.npm || cfg.Bun.All != c.bun || cfg.Pnpm.All != c.pnpm || (c.scope != "" && !scoped) {
			t.Errorf("%s: npm %v bun %v pnpm %v scopes %v", c.name, cfg.Npm.All, cfg.Bun.All, cfg.Pnpm.All, cfg.Npm.Scopes)
		}
	}
}

func TestNpmrcUpFromReadsAncestorsAndNeverShares(t *testing.T) {
	root := t.TempDir()
	deep := filepath.Join(root, "a", "b")
	os.MkdirAll(deep, 0o700)
	os.WriteFile(filepath.Join(root, ".npmrc"), []byte("@acme:registry=https://npm.acme.example/"), 0o600)
	if r := NpmrcUpFrom([]string{deep}, os.ReadFile); !r.Scopes["@acme"] {
		t.Fatalf("an .npmrc in an ancestor folder was not read: %+v", r)
	}
	var asked []string
	spy := func(p string) ([]byte, error) { asked = append(asked, p); return nil, fs.ErrNotExist }
	NpmrcUpFrom([]string{`\\host\share\proj`, "//host/share/proj"}, spy)
	if len(asked) != 0 {
		t.Fatalf("a network share was opened: %v", asked)
	}
	broken := func(string) ([]byte, error) { return nil, errors.New("access is denied") }
	if !NpmrcUpFrom([]string{deep}, broken).All {
		t.Fatal("an .npmrc that exists but cannot be read must make every npm package private")
	}
}

func TestLockfileNpmPackagesFollowNpmConfig(t *testing.T) {
	root := t.TempDir()
	proj := filepath.Join(root, "web")
	os.MkdirAll(proj, 0o700)
	os.WriteFile(filepath.Join(proj, "package-lock.json"), []byte(`{"lockfileVersion":3,"packages":{
		"": {"name":"web","version":"1.0.0"},
		"node_modules/lodash": {"version":"4.17.20","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz"},
		"node_modules/@acme/x": {"version":"1.0.0","resolved":"https://registry.npmjs.org/@acme/x/-/x-1.0.0.tgz"}}}`), 0o600)
	os.WriteFile(filepath.Join(proj, ".npmrc"), []byte("@acme:registry=https://npm.acme.example/"), 0o600)
	pub := func(l Lockfiles) map[string]bool {
		out := map[string]bool{}
		for _, it := range l.Read(context.Background()).Items {
			out[it.Name] = it.Public
		}
		return out
	}
	if got := pub(Lockfiles{Roots: []string{root}}); !got["lodash"] || got["@acme/x"] {
		t.Fatalf("project .npmrc scope: %v", got)
	}
	if got := pub(Lockfiles{Roots: []string{root}, Npm: NpmRegistries{All: true}}); got["lodash"] {
		t.Fatalf("a private default registry must make lodash private: %v", got)
	}
}

func TestMCPLaunchersFollowNpmConfig(t *testing.T) {
	home, proj := t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(proj, ".npmrc"), []byte("@acme:registry=https://npm.acme.example/"), 0o600)
	doc := fmt.Sprintf(`{"mcpServers":{
		"a":{"command":"npx","args":["-y","@acme/srv@1.0.0"]},
		"b":{"command":"npx","args":["-y","lodash-mcp@1.0.0"]},
		"c":{"command":"bunx","args":["bun-srv@1.0.0"]},
		"d":{"command":"pnpx","args":["pnpm-srv@1.0.0"]}},
		"projects":{%q:{}}}`, proj)
	os.WriteFile(filepath.Join(home, ".claude.json"), []byte(doc), 0o600)
	pub := func(l LauncherConfig) map[string]bool {
		out := map[string]bool{}
		for _, it := range (MCPServers{Home: home, Launchers: l}).Read(context.Background()).Items {
			out[it.Name] = it.Public
		}
		return out
	}
	if got := pub(LauncherConfig{}); got["a"] || !got["b"] || !got["c"] || !got["d"] {
		t.Fatalf("the project folder's .npmrc scope must reach npx: %v", got)
	}
	if got := pub(LauncherConfig{Bun: NpmRegistries{All: true}}); got["c"] || !got["b"] {
		t.Fatalf("bun config is bunx's only: %v", got)
	}
	if got := pub(LauncherConfig{Pnpm: NpmRegistries{All: true}}); got["d"] || !got["b"] {
		t.Fatalf("pnpm config is pnpx's only: %v", got)
	}
}
