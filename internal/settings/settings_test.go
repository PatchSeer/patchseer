package settings

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The home folder carries a planted name: no error may ever print it.
const home = `C:\Users\PLANTED-user`

func dirs(existing ...string) func(string) bool {
	return func(p string) bool { return slices.Contains(existing, p) }
}

func write(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func namesValue(err error) bool { return strings.Contains(strings.ToLower(err.Error()), "planted") }

func TestMissingFileIsPlainDefaults(t *testing.T) {
	s, found, err := Load(filepath.Join(t.TempDir(), "settings.json"))
	if err != nil || found || s.Schema != "" {
		t.Fatalf("missing file: %+v found=%v err=%v", s, found, err)
	}
	r, err := s.Resolve(home, dirs(home+`\projects`))
	if err != nil || r.DigestFolder != home+`\security-digest` || !r.ProjectRootsAuto ||
		!slices.Equal(r.ProjectRoots, []string{home + `\projects`}) || len(r.PhoneBulletins) != 0 || len(r.AlwaysFetch) != 0 {
		t.Fatalf("defaults = %+v, err %v", r, err)
	}
}

func TestLoadAcceptsAValidFile(t *testing.T) {
	s, found, err := Load(write(t, `{"schema": "patchseer-settings@1", "project_roots": ["D:\\code"],
		"digest_folder": "D:\\digests", "phone_bulletins": ["android", "samsung"], "always_fetch": ["kev"]}`))
	if err != nil || !found {
		t.Fatalf("found=%v err=%v", found, err)
	}
	r, err := s.Resolve(home, dirs(`D:\code`))
	if err != nil || r.ProjectRootsAuto || !slices.Equal(r.ProjectRoots, []string{`D:\code`}) || r.MissingRoots != 0 ||
		r.DigestFolder != `D:\digests` || !r.PhoneBulletins["android"] || !r.PhoneBulletins["samsung"] || !r.AlwaysFetch["kev"] {
		t.Fatalf("resolved = %+v, err %v", r, err)
	}
}

func TestLoadRefusesWithoutNamingTheValue(t *testing.T) {
	for _, c := range []struct{ name, body, want string }{
		{"unknown field", `{"schema": "patchseer-settings@1", "PLANTED_field": 1}`, "has an unknown field"},
		{"wrong schema", `{"schema": "PLANTED-settings@2"}`, `schema must be "patchseer-settings@2"`},
		{"no schema", `{"project_roots": ["D:\\PLANTED"]}`, "schema must be"},
		{"null", `null`, "schema must be"},
		{"wrong type", `{"schema": "patchseer-settings@1", "project_roots": "D:\\PLANTED"}`, "project_roots has the wrong type"},
		{"wrong element type", `{"schema": "patchseer-settings@1", "always_fetch": [7]}`, "always_fetch has the wrong type"},
		{"not an object", `["D:\\PLANTED"]`, "is not one JSON object"},
		{"cut short", `{"schema": "patchseer-settings@1", "digest_folder": "D:\\PLANTED`, "is not valid JSON"},
		{"two values", `{"schema": "patchseer-settings@1"} {"digest_folder": "D:\\PLANTED"}`, "more than one JSON value"},
	} {
		_, found, err := Load(write(t, c.body))
		if err == nil || !found || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: found=%v err=%v, want an error containing %q", c.name, found, err, c.want)
		}
		if namesValue(err) {
			t.Fatalf("%s: the error names the value: %v", c.name, err)
		}
	}
}

// A settings file that cannot be read gives the operating-system cause, never its path.
func TestLoadUnreadableNamesNoFolder(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "PLANTED-folder")
	p := filepath.Join(dir, "settings.json")
	if err := os.MkdirAll(p, 0o700); err != nil { // a folder where the file should be: the read fails
		t.Fatal(err)
	}
	_, found, err := Load(p)
	if err == nil || !found || !strings.HasPrefix(err.Error(), "cannot be read: ") || namesValue(err) {
		t.Fatalf("found=%v err=%v", found, err)
	}
}

func TestResolveRefusesWithoutNamingTheValue(t *testing.T) {
	for _, c := range []struct {
		name string
		s    Settings
		want string
	}{
		{"relative root", Settings{ProjectRoots: []string{`PLANTED\code`}}, "project_roots: an entry is not an absolute path"},
		{"empty root", Settings{ProjectRoots: []string{""}}, "project_roots: an entry is not an absolute path"},
		{"duplicate root", Settings{ProjectRoots: []string{`D:\PLANTED`, `d:\planted\`}}, "project_roots: an entry is listed twice"},
		{"drive root", Settings{ProjectRoots: []string{`C:\`}}, "project_roots: an entry is a drive root"},
		{"digest is home", Settings{DigestFolder: home}, "digest_folder: the home folder"},
		{"digest is home, other spelling", Settings{DigestFolder: strings.ToLower(home) + `\`}, "digest_folder: the home folder"},
		{"digest drive root", Settings{DigestFolder: `D:\`}, "digest_folder: a drive root"},
		{"digest relative", Settings{DigestFolder: `PLANTED\digest`}, "digest_folder: not an absolute path"},
		{"phone bulletin capitals", Settings{PhoneBulletins: []string{"PLANTED-phone"}}, "phone_bulletins: an entry is not a bulletin name"},
		{"phone bulletin path", Settings{PhoneBulletins: []string{`planted\phone`}}, "phone_bulletins: an entry is not a bulletin name"},
		{"always_fetch", Settings{AlwaysFetch: []string{`PLANTED\id`}}, "always_fetch: an entry is not a source ID"},
		{"always_fetch capitals", Settings{AlwaysFetch: []string{"PLANTED"}}, "always_fetch: an entry is not a source ID"},
	} {
		_, err := c.s.Resolve(home, dirs(`D:\PLANTED`))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: err %v, want %q", c.name, err, c.want)
		}
		if namesValue(err) {
			t.Fatalf("%s: the error names the value: %v", c.name, err)
		}
	}
}

// Which bulletin names exist is the source list's business (the runner checks them against the
// sources.json setting gates): settings only checks the shape, so a new bulletin source needs no
// code change and no product name is written into the program.
func TestPhoneBulletinsAreCheckedByShapeOnly(t *testing.T) {
	r, err := Settings{PhoneBulletins: []string{"pixel", "fair_phone-5"}}.Resolve(home, dirs())
	if err != nil || !r.PhoneBulletins["pixel"] || !r.PhoneBulletins["fair_phone-5"] {
		t.Fatalf("resolved %+v, err %v", r.PhoneBulletins, err)
	}
}

// Default roots: only the candidates that exist, in DefaultRootCandidates order.
func TestAutoDetectReturnsOnlyExistingCandidatesInOrder(t *testing.T) {
	existing := dirs(home+`\src`, home+`\projects`, home+`\Documents\GitHub`, home+`\elsewhere`)
	r, err := Settings{}.Resolve(home, existing)
	want := []string{home + `\projects`, home + `\Documents\GitHub`, home + `\src`}
	if err != nil || !r.ProjectRootsAuto || !slices.Equal(r.ProjectRoots, want) {
		t.Fatalf("auto roots = %v (auto %v), want %v, err %v", r.ProjectRoots, r.ProjectRootsAuto, want, err)
	}
	r, err = Settings{}.Resolve(home, dirs())
	if err != nil || len(r.ProjectRoots) != 0 || !r.ProjectRootsAuto || r.MissingRoots != 0 {
		t.Fatalf("no candidate exists: %+v, err %v", r, err)
	}
}

// A configured root that is missing (an unplugged drive) is counted, not refused, and the defaults
// are not looked for once roots are given.
func TestConfiguredRootsThatDoNotExistAreCountedNotRefused(t *testing.T) {
	r, err := Settings{ProjectRoots: []string{`D:\code`, `E:\unplugged`}}.Resolve(home, dirs(`D:\code`, home+`\projects`))
	if err != nil || r.ProjectRootsAuto || r.MissingRoots != 1 || !slices.Equal(r.ProjectRoots, []string{`D:\code`}) {
		t.Fatalf("%+v, err %v", r, err)
	}
}

func TestIsDir(t *testing.T) {
	d := t.TempDir()
	f := filepath.Join(d, "f")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if !IsDir(d) || IsDir(f) || IsDir(filepath.Join(d, "missing")) {
		t.Fatal("IsDir must be true only for an existing folder")
	}
}
