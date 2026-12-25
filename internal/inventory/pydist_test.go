package inventory

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func distInfo(t *testing.T, site, name, installer string, directURL bool) {
	t.Helper()
	d := filepath.Join(site, name)
	os.MkdirAll(d, 0o700)
	if installer != "" {
		os.WriteFile(filepath.Join(d, "INSTALLER"), []byte(installer+"\n"), 0o600)
	}
	if directURL {
		os.WriteFile(filepath.Join(d, "direct_url.json"), []byte(`{"url":"file:///C:/x/my_app","dir_info":{"editable":true}}`), 0o600)
	}
}

func TestReadSitePackages(t *testing.T) { // Review Focus 3; probe findings 2 and 3
	site := t.TempDir()
	distInfo(t, site, "typing_extensions-4.12.2.dist-info", "pip", false)
	distInfo(t, site, "Requests-2.32.3.dist-info", "uv", false)
	distInfo(t, site, "zope.interface-6.0.dist-info", "pip", false)
	distInfo(t, site, "my_app-0.1.0.dist-info", "pip", true)    // the user's own project, editable
	distInfo(t, site, "legacy-1.0.dist-info", "", false)        // no INSTALLER
	distInfo(t, site, "condapkg-1.0.dist-info", "conda", false) // not a PyPI installer
	os.MkdirAll(filepath.Join(site, "broken.dist-info"), 0o700) // no version
	os.MkdirAll(filepath.Join(site, "old-1.0.egg-info"), 0o700)
	os.WriteFile(filepath.Join(site, "older-0.9.egg-info"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(site, "something.pth"), []byte("x"), 0o600)

	items, st, err := readSitePackages(site, true)
	if err != nil || st != (siteStat{DistInfo: 7, EggInfo: 2, BadName: 1, DirectURL: 1, NoInstaller: 1, NotPyPI: 1}) {
		t.Fatalf("err %v stat %+v", err, st)
	}
	want := map[string]struct {
		version, private string
	}{
		"typing-extensions": {"4.12.2", ""}, "requests": {"2.32.3", ""}, "zope-interface": {"6.0", ""},
		"my-app": {"0.1.0", "installed from a path or URL"}, "legacy": {"1.0", "installer unknown"}, "condapkg": {"1.0", "not installed from PyPI"},
	}
	if len(items) != len(want) {
		t.Fatalf("%d items, want %d: %+v", len(items), len(want), items)
	}
	for _, it := range items {
		w, ok := want[it.Name]
		if !ok || it.Ecosystem != "PyPI" || it.Version != w.version || it.Public != (w.private == "") || it.Extra["private"] != w.private {
			t.Fatalf("item %+v, want %+v", it, w)
		}
	}
	items, _, _ = readSitePackages(site, false) // the environment's index is private: nothing is public
	for _, it := range items {
		if it.Public || it.Extra["private"] != "pip or uv configuration" {
			t.Fatalf("private environment: %+v", it)
		}
	}
	if _, _, err := readSitePackages(filepath.Join(site, "missing"), true); err == nil {
		t.Fatal("an unreadable folder is an error for the caller to count")
	}
}

// An INSTALLER over 64 bytes is refused (Global Constraints: caps on files read), even when its
// trimmed text would name pip.
func TestReadSitePackagesRefusesALargeInstaller(t *testing.T) {
	site := t.TempDir()
	distInfo(t, site, "padded-1.0.dist-info", "pip"+strings.Repeat(" ", 70), false)
	distInfo(t, site, "plain-1.0.dist-info", "pip", false) // control
	items, st, err := readSitePackages(site, true)
	if err != nil || len(items) != 2 || st.NotPyPI != 1 {
		t.Fatalf("err %v stat %+v items %+v", err, st, items)
	}
	for _, it := range items {
		if it.Public != (it.Name == "plain") {
			t.Fatalf("%+v", it)
		}
	}
}

func TestPyPIName(t *testing.T) {
	for in, want := range map[string]string{"Typing_Extensions": "typing-extensions", "zope.interface": "zope-interface", "foo__bar": "foo-bar", "A-B_c.d": "a-b-c-d", "requests": "requests"} {
		if got := pypiName(in); got != want {
			t.Errorf("pypiName(%q) = %q, want %q", in, got, want)
		}
	}
}
