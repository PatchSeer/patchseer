package inventory

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
)

// site makes dir\Lib\site-packages and returns it.
func site(t *testing.T, dir string) string {
	t.Helper()
	s := filepath.Join(dir, "Lib", "site-packages")
	if err := os.MkdirAll(s, 0o700); err != nil {
		t.Fatal(err)
	}
	return s
}

// receipts writes what uv and pipx keep about a tool each installed, with no option that names an index.
func receipts(t *testing.T, uvTool, pipxVenv string) {
	t.Helper()
	os.WriteFile(filepath.Join(venvDir(t, uvTool), "uv-receipt.toml"), []byte("[tool]\nentrypoints = []\n"), 0o600)
	os.WriteFile(filepath.Join(venvDir(t, pipxVenv), "pipx_metadata.json"), []byte(`{"main_package": {"pip_args": []}}`), 0o600)
}

// venvDir makes dir and returns it.
func venvDir(t *testing.T, dir string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestPythonEnvsReadsEveryKindOfEnvironment(t *testing.T) { // probe finding 3
	top := t.TempDir()
	home, appData, local, root := filepath.Join(top, "home"), filepath.Join(top, "roaming"), filepath.Join(top, "local"), filepath.Join(top, "code")
	global := filepath.Join(top, "pythoncore-3.14-64")
	distInfo(t, site(t, global), "aiolimiter-1.2.1.dist-info", "pip", false)
	distInfo(t, site(t, global), "pip-26.2.2.dist-info", "pip", true) // uv's bundled pip: from a local wheel
	uvPy := filepath.Join(appData, "uv", "python", "cpython-3.12-windows-x86_64-none")
	distInfo(t, site(t, uvPy), "setuptools-84.2.0.dist-info", "pip", false)
	distInfo(t, site(t, filepath.Join(appData, "uv", "tools", "ruff")), "ruff-0.9.0.dist-info", "uv", false)
	receipts(t, filepath.Join(appData, "uv", "tools", "ruff"), filepath.Join(home, "pipx", "venvs", "black"))
	distInfo(t, site(t, filepath.Join(home, "pipx", "venvs", "black")), "black-25.1.0.dist-info", "pip", false)
	userSite := filepath.Join(appData, "Python", "Python314", "site-packages")
	distInfo(t, userSite, "arrow-1.4.0.dist-info", "pip", false)
	storeSite := filepath.Join(local, "Packages", "PythonSoftwareFoundation.Python.3.12_qbz5n2kfra8p0", "LocalCache", "local-packages", "Python312", "site-packages")
	distInfo(t, storeSite, "anyio-4.14.2.dist-info", "pip", false)
	venv := filepath.Join(root, "proj", ".venv")
	os.WriteFile(filepath.Join(venvDir(t, venv), "pyvenv.cfg"), []byte("home = x\nversion = 3.14.6\n"), 0o600)
	distInfo(t, site(t, venv), "certifi-2026.7.22.dist-info", "uv", false)
	distInfo(t, site(t, venv), "duckdb-1.5.5.dist-info", "uv", false)
	site(t, filepath.Join(root, "proj2", "venv")) // no pyvenv.cfg: not an environment
	deep := filepath.Join(root, "a", "b", "c", "d", "e", "f", ".venv")
	os.WriteFile(filepath.Join(venvDir(t, deep), "pyvenv.cfg"), []byte("home = x\n"), 0o600)
	distInfo(t, site(t, deep), "toodeep-1.0.dist-info", "pip", false) // depth 7: beyond the walk

	r := PythonEnvs{Home: home, AppData: appData, LocalAppData: local, Roots: []string{root},
		Registry: func() []string { return []string{global, uvPy} }} // uv's interpreter is also registered: read once
	res := r.Read(context.Background())
	if res.Err != "" || !res.Present || res.Units != 7 || res.Unread != 0 || res.Count != 9 || len(res.Items) != 9 {
		t.Fatalf("%+v items %d", res, len(res.Items))
	}
	kinds, public := map[string]int{}, 0
	for _, it := range res.Items {
		kinds[it.Extra["env"]]++
		if it.Public {
			public++
		}
		if it.Kind != KindPackage || it.Ecosystem != "PyPI" || it.Source == "" {
			t.Fatalf("%+v", it)
		}
	}
	if public != 8 || kinds["global"] != 2 || kinds["uv_python"] != 1 || kinds["uv_tool"] != 1 || kinds["pipx"] != 1 || kinds["user"] != 1 || kinds["store"] != 1 || kinds["venv"] != 2 {
		t.Fatalf("public %d kinds %v", public, kinds)
	}
	if res.Skipped["venv folder without pyvenv.cfg"] != 1 || res.Skipped["installed from a path or URL (not sent)"] != 1 {
		t.Fatalf("skipped %v", res.Skipped)
	}
}

func TestPythonEnvsPrivacyFollowsTheIndexRules(t *testing.T) { // Review Focus 3, Question 20
	top := t.TempDir()
	home, appData, root := filepath.Join(top, "home"), filepath.Join(top, "roaming"), filepath.Join(top, "code")
	global := filepath.Join(top, "py")
	distInfo(t, site(t, global), "a-1.0.dist-info", "pip", false)
	distInfo(t, site(t, filepath.Join(appData, "uv", "tools", "t")), "b-1.0.dist-info", "uv", false)
	distInfo(t, site(t, filepath.Join(home, "pipx", "venvs", "p")), "c-1.0.dist-info", "pip", false)
	receipts(t, filepath.Join(appData, "uv", "tools", "t"), filepath.Join(home, "pipx", "venvs", "p"))
	venv := filepath.Join(root, "proj", ".venv")
	os.WriteFile(filepath.Join(venvDir(t, venv), "pyvenv.cfg"), []byte("home = x\n"), 0o600)
	distInfo(t, site(t, venv), "d-1.0.dist-info", "uv", false)
	priv := filepath.Join(root, "corp", ".venv")
	os.WriteFile(filepath.Join(venvDir(t, priv), "pyvenv.cfg"), []byte("home = x\n"), 0o600)
	os.WriteFile(filepath.Join(root, "corp", "pyproject.toml"), []byte("[tool.uv]\nindex-url = \"https://pypi.corp.example/simple\"\n"), 0o600)
	distInfo(t, site(t, priv), "e-1.0.dist-info", "uv", false)
	publicNames := func(pip, uv bool) string {
		res := PythonEnvs{Home: home, AppData: appData, LocalAppData: filepath.Join(top, "local"), Roots: []string{root}, PipPrivate: pip, UvPrivate: uv,
			Registry: func() []string { return []string{global} }}.Read(context.Background())
		var names []string
		for _, it := range res.Items {
			if it.Public {
				names = append(names, it.Name)
			}
		}
		sort.Strings(names)
		return strings.Join(names, ",")
	}
	for _, c := range []struct {
		pip, uv bool
		want    string
	}{
		{false, false, "a,b,c,d"}, // e is private through its project's pyproject.toml
		{true, false, "b"},        // pip private: everything pip installs into, and the global and venv (fail closed)
		{false, true, "c"},        // uv private: uv tools, the global and venv
		{true, true, ""},
	} {
		if got := publicNames(c.pip, c.uv); got != c.want {
			t.Errorf("pip %v uv %v: public %q, want %q", c.pip, c.uv, got, c.want)
		}
	}
}

func TestPythonEnvsCountsWhatItCouldNotRead(t *testing.T) { // Review Focus 1
	top := t.TempDir()
	root := filepath.Join(top, "code")
	ok := filepath.Join(root, "p1", ".venv")
	os.WriteFile(filepath.Join(venvDir(t, ok), "pyvenv.cfg"), []byte("home = x\n"), 0o600)
	distInfo(t, site(t, ok), "a-1.0.dist-info", "pip", false)
	bad := filepath.Join(root, "p2", ".venv")
	os.WriteFile(filepath.Join(venvDir(t, bad), "pyvenv.cfg"), []byte("home = x\n"), 0o600)
	os.MkdirAll(filepath.Join(bad, "Lib"), 0o700)
	os.WriteFile(filepath.Join(bad, "Lib", "site-packages"), []byte("not a folder"), 0o600) // ReadDir fails
	res := PythonEnvs{Home: top, AppData: top, LocalAppData: top, Roots: []string{root}}.Read(context.Background())
	if res.Err != "" || res.Units != 1 || res.Unread != 1 || res.Count != 1 || res.Skipped["unreadable environment"] != 1 {
		t.Fatalf("%+v", res)
	}
}

// Milestone 3e, Task 13 (Question 57, Review Focus 5): a registered Python and PIPX_HOME on a share
// are never opened, never listed, and count unread. Two environments under the pipx share make a
// listing visible: checking only each site would list the share and count two.
func TestPythonEnvsNeverOpensANetworkPath(t *testing.T) {
	top := t.TempDir()
	share := filepath.Join(top, "share")
	reg := filepath.Join(share, "Python314")
	distInfo(t, site(t, reg), "secretpkg-1.0.dist-info", "pip", false)
	pipx := filepath.Join(share, "pipx")
	for _, tool := range []string{"tool1", "tool2"} {
		distInfo(t, site(t, filepath.Join(pipx, "venvs", tool)), "secretpkg-1.0.dist-info", "pip", false)
	}
	remote := func(p string) bool { return strings.HasPrefix(filepath.Clean(p), share) }
	res := PythonEnvs{Home: top, AppData: top, LocalAppData: top, PipxHome: pipx, Registry: func() []string { return []string{reg} }, Remote: remote}.Read(context.Background())
	if res.Unread != 2 || res.Skipped["environment on a network share (not read)"] != 2 {
		t.Fatalf("Unread %d Skipped %v", res.Unread, res.Skipped)
	}
	for _, it := range res.Items {
		if strings.Contains(it.Name, "secretpkg") {
			t.Fatalf("a package from a share was read: %+v", it)
		}
	}
}

// Milestone 3e, Task 13 (3d minor M3): a Python registered on a drive that is not present (an
// unplugged disk) was not looked at: unread, not "without Lib\site-packages".
func TestPythonEnvsDriveNotPresent(t *testing.T) {
	missing := ""
	for c := 'Z'; c >= 'D'; c-- {
		if _, err := os.Stat(string(c) + `:\`); err != nil {
			missing = string(c) + `:\Python311`
			break
		}
	}
	if missing == "" {
		t.Fatal("every drive letter from D to Z exists here: no missing drive to test with")
	}
	top := t.TempDir()
	res := PythonEnvs{Home: top, AppData: top, LocalAppData: top, Registry: func() []string { return []string{missing} }}.Read(context.Background())
	if res.Unread != 1 || res.Skipped["environment on a drive that is not present"] != 1 || res.Skipped[`environment without Lib\site-packages`] != 0 {
		t.Fatalf("Unread %d Skipped %v", res.Unread, res.Skipped)
	}
}

// A Python uninstalled but still registered (a stale PEP 514 key) names a folder that is gone: it
// is counted, never unread (that would keep every urgent item of this reader open for ever), and
// alone it is not an environment found.
func TestPythonEnvsStaleRegistryPathIsCountedNotUnread(t *testing.T) {
	top := t.TempDir()
	gone, real := filepath.Join(top, "Python311"), filepath.Join(top, "Python314")
	distInfo(t, site(t, real), "a-1.0.dist-info", "pip", false)
	res := PythonEnvs{Home: top, AppData: top, LocalAppData: top, Registry: func() []string { return []string{gone, real} }}.Read(context.Background())
	if !res.Present || res.Unread != 0 || res.Units != 1 || res.Skipped[`environment without Lib\site-packages`] != 1 {
		t.Fatalf("%+v", res)
	}
	res = PythonEnvs{Home: top, AppData: top, LocalAppData: top, Registry: func() []string { return []string{gone} }}.Read(context.Background())
	if res.Present || res.Unread != 0 {
		t.Fatalf("only a stale key: %+v", res)
	}
}

// Final review I1: a venv made from WSL or MSYS2 (pyvenv.cfg, packages under lib\python3.12\...,
// no Lib\site-packages) is counted, and alone it is not an environment found: a PC whose only
// venvs are such would otherwise fail this reader, and the run, every run.
func TestPythonEnvsPOSIXLayoutVenvAloneIsNotPresent(t *testing.T) {
	top := t.TempDir()
	root := filepath.Join(top, "code")
	venv := venvDir(t, filepath.Join(root, "app", ".venv"))
	os.WriteFile(filepath.Join(venv, "pyvenv.cfg"), []byte("home = /usr/bin\n"), 0o600)
	distInfo(t, filepath.Join(venv, "lib", "python3.12", "site-packages"), "a-1.0.dist-info", "pip", false)
	res := PythonEnvs{Home: top, AppData: top, LocalAppData: top, Roots: []string{root}}.Read(context.Background())
	if res.Present || res.Err != "" || res.Unread != 0 || res.Skipped[`environment without Lib\site-packages`] != 1 {
		t.Fatalf("%+v", res)
	}
}

func TestPythonEnvsNothingIsNotPresent(t *testing.T) {
	top := t.TempDir()
	res := PythonEnvs{Home: top, AppData: top, LocalAppData: top, Roots: []string{filepath.Join(top, "none")}}.Read(context.Background())
	if res.Present || res.Err != "" || res.Count != 0 {
		t.Fatalf("%+v", res)
	}
}

func TestPythonEnvsKeepEveryCopy(t *testing.T) {
	root := t.TempDir()
	var want []string
	for _, proj := range []string{"a", "b"} {
		venv := venvDir(t, filepath.Join(root, proj, ".venv"))
		os.WriteFile(filepath.Join(venv, "pyvenv.cfg"), []byte("home = x\n"), 0o600)
		distInfo(t, site(t, venv), "certifi-2026.7.22.dist-info", "uv", false)
		want = append(want, site(t, venv))
	}
	res := PythonEnvs{Roots: []string{root}}.Read(context.Background())
	if len(res.Items) != 1 || !slices.Equal(res.Items[0].Copies(), want) {
		t.Errorf("got %+v, want one item with %q", res.Items, want)
	}
}
