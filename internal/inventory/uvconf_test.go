package inventory

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestUvConfigPrivateRules(t *testing.T) {
	cases := []struct {
		text      string
		pyproject bool
		private   bool
	}{
		{`index-url = "https://pypi.org/simple"`, false, false},
		{`index-url = "https://pypi.corp.example/simple"`, false, true},
		{`extra-index-url = ["https://x.example/simple"]`, false, true},
		{"[[index]]\nname = \"corp\"\nurl = \"https://corp.example/simple\"", false, true},
		{"[pip]\nindex-url = \"https://corp.example/simple\"", false, true},
		{"no-index = true", false, true},
		{`find-links = ["./wheels"]`, false, true},
		{`allow-insecure-host = ["corp.example"]`, false, true},
		{"native-tls = true", false, false},
		{"[project]\nname = \"x\"", true, false},
		{"[tool.uv]\nindex-url = \"https://corp.example/simple\"", true, true},
		{"[[tool.uv.index]]\nurl = \"https://corp.example/simple\"", true, true},
		{"[tool.uv.pip]\nextra-index-url = [\"https://corp.example\"]", true, true},
		{"[tool.ruff]\nindex-url = \"https://corp.example\"", true, false},
		{`tool.uv.index-url = "https://corp.example/simple"`, true, true},
	}
	for _, c := range cases {
		if got := uvConfigPrivate([]byte(c.text), c.pyproject); got != c.private {
			t.Errorf("%q (pyproject %v): %v, want %v", c.text, c.pyproject, got, c.private)
		}
	}
}

func TestUvPrivateIndexSources(t *testing.T) {
	appdata, progdata, cfg := t.TempDir(), t.TempDir(), filepath.Join(t.TempDir(), "conf.toml")
	base := map[string]string{"APPDATA": appdata, "PROGRAMDATA": progdata}
	corp := `index-url = "https://corp.example/simple"`
	cases := []struct {
		name   string
		env    map[string]string
		files  map[string]string
		broken []string
		want   bool
	}{
		{"nothing", base, nil, nil, false},
		{"UV_INDEX_URL corp", map[string]string{"UV_INDEX_URL": "https://corp.example/simple"}, nil, nil, true},
		{"UV_INDEX_URL pypi", map[string]string{"UV_INDEX_URL": "https://pypi.org/simple"}, nil, nil, false},
		{"UV_DEFAULT_INDEX corp", map[string]string{"UV_DEFAULT_INDEX": "https://corp.example/simple"}, nil, nil, true},
		{"UV_EXTRA_INDEX_URL", map[string]string{"UV_EXTRA_INDEX_URL": "https://pypi.org/simple"}, nil, nil, true},
		{"UV_INDEX", map[string]string{"UV_INDEX": "corp=https://corp.example/simple"}, nil, nil, true},
		{"UV_FIND_LINKS", map[string]string{"UV_FIND_LINKS": "./wheels"}, nil, nil, true},
		{"UV_NO_INDEX", map[string]string{"UV_NO_INDEX": "1"}, nil, nil, true},
		{"UV_INSECURE_HOST", map[string]string{"UV_INSECURE_HOST": "corp.example"}, nil, nil, true},
		{"user uv.toml", base, map[string]string{filepath.Join(appdata, "uv", "uv.toml"): corp}, nil, true},
		{"system uv.toml", base, map[string]string{filepath.Join(progdata, "uv", "uv.toml"): corp}, nil, true},
		{"UV_CONFIG_FILE", map[string]string{"UV_CONFIG_FILE": cfg}, map[string]string{cfg: corp}, nil, true},
		{"unreadable user uv.toml", base, nil, []string{filepath.Join(appdata, "uv", "uv.toml")}, true},
	}
	for _, c := range cases {
		if got := UvPrivateIndex(fakeMachine(c.env, c.files, c.broken...)); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestProjectIndexPrivate(t *testing.T) {
	type tree map[string]string
	cases := []struct {
		name string
		t    tree
		want bool
	}{
		{"nothing", tree{}, false},
		{"pyproject in the project folder", tree{"proj/pyproject.toml": "[tool.uv]\nindex-url = \"https://corp.example/simple\""}, true},
		{"uv.toml at the root", tree{"uv.toml": "[[index]]\nurl = \"https://corp.example/simple\""}, true},
		{"venv pip.ini beside the requirements", tree{"proj/sub/.venv/pip.ini": "[global]\nindex-url = https://corp.example/simple"}, true},
		{"venv pip.ini in a parent folder", tree{"proj/.venv/pip.ini": "[global]\nindex-url = https://corp.example/simple"}, true}, // R7, 2026-12-25
		{"a pyproject without uv tables", tree{"proj/pyproject.toml": "[project]\nname = \"x\""}, false},
	}
	for _, c := range cases {
		top := t.TempDir()
		root := filepath.Join(top, "root")
		for rel, body := range c.t {
			p := filepath.Join(root, filepath.FromSlash(rel))
			os.MkdirAll(filepath.Dir(p), 0o700)
			os.WriteFile(p, []byte(body), 0o600)
		}
		os.WriteFile(filepath.Join(top, "pyproject.toml"), []byte("[tool.uv]\nindex-url = \"https://corp.example/simple\""), 0o600) // above the root: never read
		sub := filepath.Join(root, "proj", "sub")
		os.MkdirAll(sub, 0o700)
		if got := ProjectIndexPrivate(sub, root, os.ReadFile); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// to-do (pip-compile): "requests==2.32.3 \" then "--hash=" lines is a pin.
func TestHashedPinIsPinned(t *testing.T) {
	text := "requests==2.32.3 " + `\` + "\n    --hash=sha256:aa " + `\` + "\n    --hash=sha256:bb\nflask>=2\n"
	items, n, unpinned, err := parseRequirements([]byte(text))
	if err != nil || n != 1 || unpinned != 1 || len(items) != 1 || items[0].Name != "requests" || items[0].Version != "2.32.3" {
		t.Fatalf("items %+v n %d unpinned %d err %v", items, n, unpinned, err)
	}
}

func TestRequirementsFollowUvAndProjectConfig(t *testing.T) {
	mk := func(pyproject string) string {
		root := t.TempDir()
		os.WriteFile(filepath.Join(root, "requirements.txt"), []byte("requests==2.32.3\n"), 0o600)
		if pyproject != "" {
			os.WriteFile(filepath.Join(root, "pyproject.toml"), []byte(pyproject), 0o600)
		}
		return root
	}
	public := func(l Lockfiles) bool {
		items := l.Read(context.Background()).Items
		return len(items) == 1 && items[0].Public
	}
	if !public(Lockfiles{Roots: []string{mk("")}}) {
		t.Fatal("control: a plain requirements pin is public")
	}
	if public(Lockfiles{Roots: []string{mk("[tool.uv]\nindex-url = \"https://corp.example/simple\"")}}) {
		t.Fatal("a project's [tool.uv] index must make its requirements private")
	}
	if public(Lockfiles{Roots: []string{mk("")}, UvPrivateIndex: true}) {
		t.Fatal("uv's own configuration must make requirements private")
	}
}

func TestMCPUvxAndPipxFollowConfig(t *testing.T) {
	home, proj := t.TempDir(), t.TempDir()
	doc := `{"mcpServers":{"u":{"command":"uvx","args":["uv-srv==1.0"]},"p":{"command":"pipx","args":["run","pipx-srv==1.0"]}},"projects":{` +
		`"` + filepath.ToSlash(proj) + `":{}}}`
	os.WriteFile(filepath.Join(home, ".claude.json"), []byte(doc), 0o600)
	pub := func(l LauncherConfig) map[string]bool {
		out := map[string]bool{}
		for _, it := range (MCPServers{Home: home, Launchers: l}).Read(context.Background()).Items {
			out[it.Name] = it.Public
		}
		return out
	}
	if got := pub(LauncherConfig{}); !got["u"] || !got["p"] {
		t.Fatalf("control: %v", got)
	}
	if got := pub(LauncherConfig{Uv: true}); got["u"] || !got["p"] {
		t.Fatalf("uv config is uvx's: %v", got)
	}
	if got := pub(LauncherConfig{Pip: true}); !got["u"] || got["p"] {
		t.Fatalf("pip config is pipx's: %v", got)
	}
	os.WriteFile(filepath.Join(proj, "uv.toml"), []byte(`index-url = "https://corp.example/simple"`), 0o600)
	if got := pub(LauncherConfig{}); got["u"] {
		t.Fatalf("a project folder's uv.toml must reach uvx: %v", got)
	}
}
