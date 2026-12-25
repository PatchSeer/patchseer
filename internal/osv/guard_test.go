package osv

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/patchseer/patchseer/internal/inventory"
)

func write(t *testing.T, path, body string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(path), 0o700)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The end-to-end guard (spec §2.3, Question 20, Review Focus 1): one of every private form, read by
// the real readers, and the exact request JSON checked. Four public controls prove it examined
// something: a guard that saw nothing would pass.
func TestNothingPrivateReachesOSV(t *testing.T) {
	top := t.TempDir()
	home, root := filepath.Join(top, "home"), filepath.Join(top, "code")
	write(t, filepath.Join(home, ".npmrc"), "@acme:registry=https://npm.acme.example/\n//npm.acme.example/:_authToken=tok\n")
	write(t, filepath.Join(root, "web", "package-lock.json"), `{"lockfileVersion":3,"packages":{
		"": {"name":"secret-root-project","version":"1.0.0"},
		"apps/secret-workspace": {"name":"secret-workspace","version":"1.0.0"},
		"node_modules/secret-file-dep": {"version":"1.0.0","resolved":"file:../secret-file-dep"},
		"node_modules/secret-linked": {"version":"1.0.0","link":true},
		"node_modules/@acme/secret-scoped": {"version":"1.0.0","resolved":"https://registry.npmjs.org/@acme/secret-scoped/-/secret-scoped-1.0.0.tgz"},
		"node_modules/lodash": {"version":"4.17.20","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz"}}}`)
	write(t, filepath.Join(root, "pyinc", "requirements.txt"), "-r ../shared/base.in\nsecret-py-include==1.0\n")
	write(t, filepath.Join(root, "shared", "base.in"), "--extra-index-url https://pypi.corp.example/simple\n")
	write(t, filepath.Join(root, "pyuv", "requirements.txt"), "secret-py-uv==1.0\n")
	write(t, filepath.Join(root, "pyuv", "pyproject.toml"), "[tool.uv]\nindex-url = \"https://pypi.corp.example/simple\"\n")
	write(t, filepath.Join(root, "pyvenv", "requirements.txt"), "secret-py-venv==1.0\n")
	write(t, filepath.Join(root, "pyvenv", ".venv", "pip.ini"), "[global]\nindex-url = https://pypi.corp.example/simple\n")
	write(t, filepath.Join(root, "pyvenv", ".venv", "pyvenv.cfg"), "home = x\n")
	// pip writes a dist-info folder's name with "_" for "-" (probe finding 2)
	write(t, filepath.Join(root, "pyvenv", ".venv", "Lib", "site-packages", "secret_py_venv_dist-1.0.dist-info", "INSTALLER"), "pip\n")
	// Python environments (milestone 3d): the user's own project installed editably, a wheel from a
	// path (both direct_url.json), and a public control.
	pysite := filepath.Join(root, "pyproj", ".venv", "Lib", "site-packages")
	write(t, filepath.Join(root, "pyproj", ".venv", "pyvenv.cfg"), "home = x\n")
	for _, d := range []string{"secret_editable_app-0.1.0.dist-info", "secret_path_dep-1.0.dist-info"} {
		write(t, filepath.Join(pysite, d, "INSTALLER"), "pip\n")
		write(t, filepath.Join(pysite, d, "direct_url.json"), `{"url":"file:///C:/x/y"}`)
	}
	write(t, filepath.Join(pysite, "urllib3-2.2.1.dist-info", "INSTALLER"), "pip\n")
	write(t, filepath.Join(root, "pypub", "requirements.txt"), "requests==2.32.3\n")
	write(t, filepath.Join(root, "gomod", "go.mod"), "module example.com/secretorg/app\n")
	write(t, filepath.Join(root, "gomod", "go.sum"), "example.com/secretorg/lib v1.0.0 h1:x=\ngolang.org/x/text v0.3.0 h1:y=\n")
	claude := map[string]any{
		"mcpServers": map[string]any{
			"pub":   map[string]any{"command": "npx", "args": []string{"-y", "public-mcp@1.0.0"}},
			"scope": map[string]any{"command": "npx", "args": []string{"-y", "@acme/secret-mcp@1.0.0"}},
			"env":   map[string]any{"command": "npx", "args": []string{"-y", "secret-env-mcp@1.0.0"}, "env": map[string]string{"npm_config_registry": "https://npm.corp.example/"}},
			"flag":  map[string]any{"command": "npx", "args": []string{"--registry", "https://npm.corp.example/", "secret-flag-mcp@1.0.0"}},
			"path":  map[string]any{"command": "node", "args": []string{filepath.Join(root, "secret-local-server.js")}},
			"http":  map[string]any{"type": "http", "url": "https://secret-host.example/mcp?token=abc"},
			"with": map[string]any{"command": "uvx", "args": []string{"--with", "./secret-local-extra", // a path given to --with
				"--with", "secret-with-extra==1.0", "x"}}, // a package under a private uv index (pyuv's pyproject.toml)
		},
		"projects": map[string]any{filepath.ToSlash(filepath.Join(root, "web")): map[string]any{}},
	}
	// The npx cache (final review M8): an unversioned public server whose cached copy was resolved
	// from a private registry gives no version; one resolved from the public registry does.
	claude["mcpServers"].(map[string]any)["cache-a"] = map[string]any{"command": "npx", "args": []string{"-y", "cache-pub-a"}}
	claude["mcpServers"].(map[string]any)["cache-b"] = map[string]any{"command": "npx", "args": []string{"-y", "cache-pub-b"}}
	cache := filepath.Join(top, "npm-cache")
	for _, e := range []struct{ hash, name, version, resolved string }{
		{"aaaaaaaaaaaaaaaa", "cache-pub-a", "9.9.9-secretcache", "https://npm.corp.example/cache-pub-a/-/cache-pub-a-9.9.9.tgz"},
		{"bbbbbbbbbbbbbbbb", "cache-pub-b", "3.4.5", "https://registry.npmjs.org/cache-pub-b/-/cache-pub-b-3.4.5.tgz"},
	} {
		d := filepath.Join(cache, "_npx", e.hash)
		write(t, filepath.Join(d, "package.json"), `{"dependencies":{"`+e.name+`":"^1.0.0"}}`)
		write(t, filepath.Join(d, "node_modules", e.name, "package.json"), `{"version":"`+e.version+`"}`)
		write(t, filepath.Join(d, "package-lock.json"), `{"packages":{"node_modules/`+e.name+`":{"version":"`+e.version+`","resolved":"`+e.resolved+`"}}}`)
	}
	b, _ := json.Marshal(claude)
	write(t, filepath.Join(home, ".claude.json"), string(b))

	m := inventory.RealMachine()
	m.Getenv = func(k string) string {
		switch strings.ToUpper(k) {
		case "USERPROFILE":
			return home
		case "APPDATA", "LOCALAPPDATA", "PROGRAMDATA":
			return filepath.Join(top, strings.ToLower(k))
		}
		return ""
	}
	m.Environ = func() []string { return nil }
	m.LookPath = func(string) (string, error) { return "", exec.ErrNotFound } // never this PC's own npm
	launchers := inventory.ReadLauncherConfig(m)
	readers := []inventory.Reader{
		inventory.Lockfiles{Roots: []string{root}, Npm: launchers.Npm, UvPrivateIndex: launchers.Uv, PipPrivateIndex: launchers.Pip},
		inventory.MCPServers{Home: home, ProjectRoots: []string{root}, Launchers: launchers, NpmCache: cache},
		inventory.PythonEnvs{Home: home, AppData: filepath.Join(top, "appdata"), LocalAppData: filepath.Join(top, "localappdata"), Roots: []string{root},
			PipPrivate: launchers.Pip, UvPrivate: launchers.Uv, Registry: func() []string { return nil }},
	}
	var items []inventory.Item
	for _, r := range readers {
		res := r.Read(context.Background())
		if res.Err != "" {
			t.Fatalf("%s: %s", r.Name(), res.Err)
		}
		items = append(items, res.Items...)
	}
	plan := Build(items)
	sent, _ := json.Marshal(plan.Queries)
	for _, secret := range []string{"secret-root-project", "secret-workspace", "secret-file-dep", "secret-linked",
		"secret-scoped", "secret-mcp", "secret-env-mcp", "secret-flag-mcp", "secret-local-server", "secret-host",
		"secret-py-include", "secret-py-uv", "secret-py-venv", "secretorg", "acme", "corp.example", "tok",
		"secret-editable-app", "secret-path-dep", "secret-py-venv-dist", "secret-local-extra", "secret-with-extra", "secretcache"} {
		if strings.Contains(string(sent), secret) {
			t.Fatalf("%q would be sent to OSV: %s", secret, sent)
		}
	}
	for _, control := range []string{`"lodash","version":"4.17.20"`, `"requests","version":"2.32.3"`, `"golang.org/x/text"`, `"public-mcp","version":"1.0.0"`,
		`"urllib3","version":"2.2.1"`, `"cache-pub-b","version":"3.4.5"`} {
		if !strings.Contains(string(sent), control) {
			t.Fatalf("public control %s missing (the guard examined less than it should): %s", control, sent)
		}
	}
	// 19 private items, seen by the build: 9 from the lockfiles reader (the root, the workspace
	// member, the file: and linked dependencies, the scoped package, the three requirements pins, the
	// private Go module), 7 from the MCP reader (scope, env, flag, local path, HTTP, the uvx server
	// "with" and its --with package: both private because the pyuv project under the roots names a
	// private uv index) and 3 Python environment packages (the editable project, the path wheel, the
	// package of a venv whose pip.ini is private). The --with path is counted by the reader, never an item.
	if n := plan.NotSent["private"]; n != 19 {
		t.Fatalf("%d items counted private, want 19; %d items examined in all: the planted tree was not read as built (%v)", n, len(items), plan.NotSent)
	}
	fmt.Fprintf(os.Stderr, "guard examined %d items: %d queries, not sent %v\n", len(items), len(plan.Queries), plan.NotSent)
}
