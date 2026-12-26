package inventory_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/osv"
)

// Private packages stay private (R7, 2026-12-25): each case ends in osv.Build, the one place that decides
// what is asked about, and each private source has its public twin, which is asked about.

func put(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// installed puts one pip-installed package in a site-packages folder.
func installed(t *testing.T, site, name string) {
	t.Helper()
	put(t, filepath.Join(site, name+"-1.0.dist-info", "INSTALLER"), "pip\n")
}

func env(dir string) string { return filepath.Join(dir, "Lib", "site-packages") }

// asked is the names osv.Build would ask about.
func asked(items []inventory.Item) []string {
	var out []string
	for _, q := range osv.Build(items).Queries {
		out = append(out, q.Name)
	}
	slices.Sort(out)
	return out
}

const corp = "https://pypi.corp.example/simple"

func TestPipxPrivateIndexIsNeverAsked(t *testing.T) {
	meta := func(main, injected string) string {
		return `{"main_package": {"package": "black", "pip_args": ` + main + `}, "injected_packages": {"plug": {"pip_args": ` + injected + `}}, "venv_args": [], "pipx_metadata_version": "0.13"}`
	}
	for name, c := range map[string]struct {
		meta       string
		uvIsCorp   bool
		wantPublic bool
	}{
		"no options":            {meta("[]", "[]"), false, true},
		"the public index":      {meta(`["--index-url", "https://pypi.org/simple"]`, `["--no-cache-dir"]`), false, true},
		"a private index":       {meta(`["--index-url", "`+corp+`"]`, "[]"), false, false},
		"with an equals sign":   {meta(`["--index-url=`+corp+`"]`, "[]"), false, false},
		"short":                 {meta(`["-i", "`+corp+`"]`, "[]"), false, false},
		"short, joined":         {meta(`["-i`+corp+`"]`, "[]"), false, false},
		"links":                 {meta(`["-f", "C:/wheels"]`, "[]"), false, false},
		"an extra index":        {meta(`["--pre", "--extra-index-url", "`+corp+`"]`, "[]"), false, false},
		"an injected package's": {meta("[]", `["--index-url", "`+corp+`"]`), false, false},
		"no file":               {"", false, false},
		"not JSON":              {"{", false, false},
		"no main package":       {`{"injected_packages": {}}`, false, false},
		"options as one text":   {meta(`"--index-url x"`, "[]"), false, false},
		"installed by uv, whose own index is private": {`{"backend": "uv", "main_package": {"pip_args": []}}`, true, false},
		"installed by uv":  {`{"backend": "uv", "main_package": {"pip_args": []}}`, false, true},
		"from a lock file": {`{"main_package": {"pip_args": [], "lock_file": "C:/x/pylock.toml"}}`, false, false},
	} {
		home := t.TempDir()
		venv := filepath.Join(home, "pipx", "venvs", "black")
		installed(t, env(venv), "black")
		if c.meta != "" {
			put(t, filepath.Join(venv, "pipx_metadata.json"), c.meta)
		}
		res := inventory.PythonEnvs{Home: home, UvPrivate: c.uvIsCorp}.Read(context.Background())
		if got := asked(res.Items); len(res.Items) != 1 || (len(got) == 1) != c.wantPublic {
			t.Errorf("%s: %d items, asked about %v", name, len(res.Items), got)
		}
	}
}

func TestUvToolPrivateIndexIsNeverAsked(t *testing.T) {
	head := "[tool]\nrequirements = [{ name = \"ruff\" }]\nentrypoints = [\n    { name = \"ruff\", install-path = \"C:/x/ruff.exe\", from = \"ruff\" },\n]\n"
	for name, c := range map[string]struct {
		receipt    string
		wantPublic bool
	}{
		"no options":                        {head, true},
		"another option":                    {head + "\n[tool.options]\nprerelease = \"allow\"\n", true},
		"the public index":                  {head + "\n[tool.options]\nindex-url = \"https://pypi.org/simple\"\n", true},
		"a private index":                   {head + "\n[tool.options]\nindex-url = \"" + corp + "\"\n", false},
		"an extra index":                    {head + "\n[tool.options]\nextra-index-url = [\"" + corp + "\"]\n", false},
		"uv's newer form":                   {head + "\n[tool.options]\nindex = [{ url = \"" + corp + "\", explicit = false, default = true }]\n", false},
		"links":                             {head + "\n[tool.options]\nfind-links = [\"C:/wheels\"]\n", false},
		"the requirement's own":             {"[tool]\nrequirements = [{ name = \"ruff\", index = \"" + corp + "\" }]\nentrypoints = []\n", false},
		"the requirement's own, one a line": {"[tool]\nrequirements = [\n    { name = \"ruff\" },\n    { name = \"x\", index = \"" + corp + "\" },\n]\n", false},
		"no file":                           {"", false},
		"not a receipt":                     {"hello\n", false},
	} {
		roaming := t.TempDir()
		tool := filepath.Join(roaming, "uv", "tools", "ruff")
		installed(t, env(tool), "ruff")
		if c.receipt != "" {
			put(t, filepath.Join(tool, "uv-receipt.toml"), c.receipt)
		}
		res := inventory.PythonEnvs{AppData: roaming}.Read(context.Background())
		if got := asked(res.Items); len(res.Items) != 1 || (len(got) == 1) != c.wantPublic {
			t.Errorf("%s: %d items, asked about %v", name, len(res.Items), got)
		}
	}
}

// pip run inside a project's environment reads that environment's pip.ini, wherever below the environment
// the requirements file is.
func TestVenvPipConfigCoversFoldersBelow(t *testing.T) {
	for name, c := range map[string]struct {
		at, ini    string
		wantPublic bool
	}{
		"beside the file":         {"code/app/.venv/pip.ini", "[global]\nindex-url = " + corp + "\n", false},
		"above the file":          {"code/.venv/pip.ini", "[global]\nindex-url = " + corp + "\n", false},
		"above, named venv":       {"code/venv/pip.ini", "[global]\nextra-index-url = " + corp + "\n", false},
		"above, the public index": {"code/.venv/pip.ini", "[global]\nindex-url = https://pypi.org/simple\n", true},
		"above the project root":  {".venv/pip.ini", "[global]\nindex-url = " + corp + "\n", true},
	} {
		top := t.TempDir()
		put(t, filepath.Join(top, filepath.FromSlash("code/app/requirements.txt")), "black==1.0\n")
		put(t, filepath.Join(top, filepath.FromSlash(c.at)), c.ini)
		res := inventory.Lockfiles{Roots: []string{filepath.Join(top, "code")}}.Read(context.Background())
		if got := asked(res.Items); len(res.Items) != 1 || (len(got) == 1) != c.wantPublic {
			t.Errorf("%s: %d items, asked about %v", name, len(res.Items), got)
		}
	}
}

// A Python's own pip.ini governs what it installs: its global packages, and the user folders, which
// do not say which Python filled them.
func TestPythonsOwnPipConfig(t *testing.T) {
	for name, c := range map[string]struct {
		ini   string
		share bool
		want  []string
	}{
		"none":             {"", false, []string{"everywhere", "mine", "stores"}},
		"the public index": {"[global]\nindex-url = https://pypi.org/simple\n", false, []string{"everywhere", "mine", "stores"}},
		"a private index":  {"[global]\nindex-url = " + corp + "\n", false, nil},
		"on a share":       {"", true, nil}, // never opened, so never known
	} {
		top := t.TempDir()
		py, roaming, local := filepath.Join(top, "Python314"), filepath.Join(top, "roaming"), filepath.Join(top, "local")
		installed(t, env(py), "everywhere")
		installed(t, filepath.Join(roaming, "Python", "Python314", "site-packages"), "mine")
		installed(t, filepath.Join(local, "Packages", "PythonSoftwareFoundation.Python.3.12_x", "LocalCache", "local-packages", "Python312", "site-packages"), "stores")
		if c.ini != "" {
			put(t, filepath.Join(py, "pip.ini"), c.ini)
		}
		res := inventory.PythonEnvs{AppData: roaming, LocalAppData: local, Registry: func() []string { return []string{py} },
			Remote: func(p string) bool { return c.share && p == py }}.Read(context.Background())
		if got := asked(res.Items); !slices.Equal(got, c.want) {
			t.Errorf("%s: asked about %v, want %v", name, got, c.want)
		}
	}
	// An unreadable one (a folder in its place) is not "none".
	top := t.TempDir()
	installed(t, env(top), "everywhere")
	if err := os.MkdirAll(filepath.Join(top, "pip.ini"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got := asked(inventory.PythonEnvs{Registry: func() []string { return []string{top} }}.Read(context.Background()).Items); got != nil {
		t.Errorf("unreadable: asked about %v", got)
	}
}

// Every environment pip or uv made can hold a pip.ini of its own.
func TestAnEnvironmentsOwnPipConfig(t *testing.T) {
	roaming, root := t.TempDir(), t.TempDir()
	uvPy := filepath.Join(roaming, "uv", "python", "cpython-3.12")
	installed(t, env(uvPy), "interp")
	put(t, filepath.Join(uvPy, "pip.ini"), "[install]\nindex-url = "+corp+"\n")
	for _, v := range []string{"open", "shut"} {
		installed(t, env(filepath.Join(root, v, ".venv")), v)
		put(t, filepath.Join(root, v, ".venv", "pyvenv.cfg"), "home = x\n")
	}
	put(t, filepath.Join(root, "shut", ".venv", "pip.ini"), "[install]\nindex-url = "+corp+"\n")
	res := inventory.PythonEnvs{AppData: roaming, Roots: []string{root}}.Read(context.Background())
	if got := asked(res.Items); len(res.Items) != 3 || !slices.Equal(got, []string{"open"}) {
		t.Errorf("%d items, asked about %v", len(res.Items), got)
	}
}

// "npx <name>" runs the user's own package when npm link put it in the global folder.
func TestLinkedNpmPackageIsNeverAsked(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("junctions are Windows'")
	}
	home, global, mine := t.TempDir(), filepath.Join(t.TempDir(), "npm", "node_modules"), t.TempDir()
	put(t, filepath.Join(global, "public-server", "package.json"), "{}")
	if err := os.MkdirAll(filepath.Join(global, "@corp"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, link := range []string{"my-server", filepath.Join("@corp", "tool")} {
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(global, link), mine).CombinedOutput(); err != nil {
			t.Fatalf("no junction: %v %s", err, out)
		}
	}
	put(t, filepath.Join(home, ".claude.json"), `{"mcpServers": {
		"a": {"command": "npx", "args": ["-y", "my-server"]}, "b": {"command": "npx", "args": ["-y", "@corp/tool@1.2.0"]},
		"c": {"command": "npx", "args": ["-y", "public-server"]}, "d": {"command": "npx", "args": ["-y", "not-installed"]}}}`)
	read := func(m inventory.MCPServers) []string { return asked(m.Read(context.Background()).Items) }
	if got := read(inventory.MCPServers{Home: home}); len(got) != 4 {
		t.Fatalf("control: %v", got)
	}
	if got := read(inventory.MCPServers{Home: home, Launchers: inventory.LauncherConfig{NpmGlobal: []string{filepath.Join(t.TempDir(), "none"), global}}}); !slices.Equal(got, []string{"not-installed", "public-server"}) {
		t.Errorf("asked about %v", got)
	}
	// A global folder on a share is never opened, so nothing says a package is not linked.
	if got := read(inventory.MCPServers{Home: home, Launchers: inventory.LauncherConfig{NpmGlobal: []string{global}}, Remote: func(p string) bool { return p == global }}); got != nil {
		t.Errorf("on a share: asked about %v", got)
	}
}

// npm's global folder is where npm's own settings put it, so npm link is found there too.
func TestNpmGlobalFolders(t *testing.T) {
	home, roaming, node := t.TempDir(), t.TempDir(), t.TempDir()
	moved, set := filepath.Join(t.TempDir(), "moved"), filepath.Join(t.TempDir(), "set")
	usual, beside := filepath.Join(roaming, "npm", "node_modules"), filepath.Join(node, "node_modules")
	for name, c := range map[string]struct {
		npmrc, env string
		want       []string
		private    bool
	}{
		"nothing set":         {"", "", []string{usual, beside}, false},
		"moved in .npmrc":     {"prefix=" + moved + "\n", "", []string{filepath.Join(moved, "node_modules"), usual, beside}, false},
		"moved by a variable": {"", set, []string{filepath.Join(set, "node_modules"), usual, beside}, false},
		"not a full path":     {"prefix=${HOME}/npm\n", "", []string{usual, beside}, true}, // where npm looks is not known
	} {
		os.Remove(filepath.Join(home, ".npmrc"))
		if c.npmrc != "" {
			put(t, filepath.Join(home, ".npmrc"), c.npmrc)
		}
		vars := map[string]string{"USERPROFILE": home, "APPDATA": roaming, "NPM_CONFIG_PREFIX": c.env, "NPM_CONFIG_GLOBALCONFIG": filepath.Join(home, "none")}
		got := inventory.ReadLauncherConfig(inventory.Machine{ReadFile: os.ReadFile,
			Getenv: func(k string) string { return vars[k] },
			Environ: func() []string {
				var out []string
				for k, v := range vars {
					out = append(out, k+"="+v)
				}
				return out
			},
			LookPath: func(string) (string, error) { return filepath.Join(node, "npm.cmd"), nil }})
		if !slices.Equal(got.NpmGlobal, c.want) || got.Npm.All != c.private {
			t.Errorf("%s: %v private %v, want %v %v", name, got.NpmGlobal, got.Npm.All, c.want, c.private)
		}
	}
}

// A server that uvx, pipx or npx runs can be a package the other readers know to be private: installed
// from a private index, or a project's own. It is the same name, so it is not asked about either (final
// review, 2026-12-25).
func TestServerOfAPrivatePackageIsNeverAsked(t *testing.T) {
	home, roaming, code := t.TempDir(), t.TempDir(), t.TempDir()
	tool := filepath.Join(roaming, "uv", "tools", "corp-mcp")
	installed(t, env(tool), "corp_mcp")
	put(t, filepath.Join(tool, "uv-receipt.toml"), "[tool]\nentrypoints = []\n\n[tool.options]\nindex-url = \""+corp+"\"\n")
	venv := filepath.Join(home, "pipx", "venvs", "corp-two")
	installed(t, env(venv), "corp_two")
	put(t, filepath.Join(venv, "pipx_metadata.json"), `{"main_package": {"pip_args": ["-i", "`+corp+`"]}}`)
	put(t, filepath.Join(code, "app", "package-lock.json"), `{"lockfileVersion": 3, "packages": {"": {"name": "my-app", "version": "1.0.0"},
		"node_modules/corp-js": {"version": "1.0.0", "resolved": "https://npm.corp.example/corp-js.tgz"}}}`)
	put(t, filepath.Join(home, ".claude.json"), `{"mcpServers": {
		"a": {"command": "uvx", "args": ["corp-mcp"]}, "b": {"command": "pipx", "args": ["run", "Corp.Two"]},
		"c": {"command": "uvx", "args": ["--with", "corp-two==1.0", "public-one"]}, "d": {"command": "npx", "args": ["-y", "my-app"]},
		"e": {"command": "npx", "args": ["-y", "corp-js@1.0.0"]}, "f": {"command": "npx", "args": ["-y", "corp-mcp"]}}}`)
	ctx := context.Background()
	items := inventory.MCPServers{Home: home}.Read(ctx).Items
	if got := asked(items); len(got) != 7 {
		t.Fatalf("control, the servers alone: asked about %v", got)
	}
	items = append(items, inventory.PythonEnvs{Home: home, AppData: roaming}.Read(ctx).Items...)
	items = append(items, inventory.Lockfiles{Roots: []string{code}}.Read(ctx).Items...)
	// npm's corp-mcp is another package than Python's.
	if got := asked(inventory.KeepPrivate(items)); !slices.Equal(got, []string{"corp-mcp", "public-one"}) {
		t.Errorf("asked about %v", got)
	}
	for _, q := range osv.Build(items).Queries {
		if q.Name == "corp-mcp" && q.Ecosystem != "npm" {
			t.Errorf("asked about Python's %s", q.Name)
		}
	}
}

// pipx splits the options without Windows in mind, so a record can hold several in one text, or quotes.
func TestPipxOptionsInOneText(t *testing.T) {
	for args, want := range map[string]bool{`"-i", "\"`+corp+`\""`: true, `"\"--index-url=`+corp+`\""`: true, `"'--index-url", "`+corp+`'"`: true,
		`"--no-cache-dir --index-url `+corp+`"`: true, `"--no-cache-dir"`: false, `"--no-cache-dir --pre"`: false} {
		home := t.TempDir()
		venv := filepath.Join(home, "pipx", "venvs", "tool-a")
		installed(t, env(venv), "tool_a")
		put(t, filepath.Join(venv, "pipx_metadata.json"), `{"main_package": {"pip_args": [`+args+`]}}`)
		got := asked(inventory.PythonEnvs{Home: home, AppData: t.TempDir()}.Read(context.Background()).Items)
		if private := len(got) == 0; private != want {
			t.Errorf("%s: private %v, want %v (asked about %v)", args, private, want, got)
		}
	}
}
