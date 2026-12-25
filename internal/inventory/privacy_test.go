package inventory

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// fakeEnv is an environment and a file system: a path in files exists with that content, a path
// in errs fails with that error, any other path does not exist. asked records every path read.
type fakeEnv struct {
	vars  map[string]string
	files map[string]string
	errs  map[string]error
	asked []string
}

func (f *fakeEnv) getenv(k string) string { return f.vars[k] }

func (f *fakeEnv) readFile(p string) ([]byte, error) {
	f.asked = append(f.asked, p)
	if err, ok := f.errs[p]; ok {
		return nil, err
	}
	if s, ok := f.files[p]; ok {
		return []byte(s), nil
	}
	return nil, &fs.PathError{Op: "open", Path: p, Err: fs.ErrNotExist}
}

// GOPRIVATE set with `go env -w` lives in the go env file, not the environment, and GONOPROXY or
// GONOSUMDB name private modules as well (Review Focus 3). The environment wins over the file for
// the same key, as the go command reads them.
func TestGoPrivate(t *testing.T) {
	appData := filepath.FromSlash("C:/fake/Roaming")
	userFile := filepath.Join(appData, "go", "env")
	cases := []struct {
		name  string
		vars  map[string]string
		files map[string]string
		want  string
		read  []string // the files it must read, in order
	}{
		{"from the environment", map[string]string{"GOPRIVATE": "example.corp/*", "APPDATA": appData}, nil,
			"example.corp/*", []string{userFile}},
		{"go env -w writes the user's go env file", map[string]string{"APPDATA": appData},
			map[string]string{userFile: "GOPRIVATE=git.corp.example\n"}, "git.corp.example", []string{userFile}},
		{"GOENV names the file", map[string]string{"GOENV": "D:/cfg/goenv", "APPDATA": appData},
			map[string]string{"D:/cfg/goenv": "GOPRIVATE=git.corp.example\r\n"}, "git.corp.example", []string{"D:/cfg/goenv"}},
		{"GOENV=off reads no file", map[string]string{"GOENV": "off", "APPDATA": appData},
			map[string]string{userFile: "GOPRIVATE=git.corp.example\n"}, "", nil},
		{"GONOSUMDB alone", map[string]string{"GONOSUMDB": "corp.example"}, nil, "corp.example", nil},
		{"union, de-duplicated, the environment wins", map[string]string{"GOPRIVATE": "a.example/*, b.example", "APPDATA": appData},
			map[string]string{userFile: "# a comment\nGOPRIVATE=not-used.example\nGONOPROXY=b.example,c.example\n" +
				"gonosumdb=lower-case.example\nGONOSUMDB=c.example,d.example\n"},
			"a.example/*,b.example,c.example,d.example", []string{userFile}},
		{"nothing set", map[string]string{"APPDATA": appData}, nil, "", []string{userFile}},
		// GOSUMDB off, or another checksum database: modules are not checked against the public
		// one, a common setup for private modules, so every module is private (security F5).
		{"GOSUMDB=off", map[string]string{"GOSUMDB": "off", "GOPRIVATE": "a.example", "APPDATA": appData}, nil, "*", []string{userFile}},
		{"GOSUMDB=off set with go env -w", map[string]string{"APPDATA": appData},
			map[string]string{userFile: "GOSUMDB=off\n"}, "*", []string{userFile}},
		{"a private checksum database", map[string]string{"GOSUMDB": "sumdb.corp.example+ab12cd34+AAAA https://sumdb.corp.example", "APPDATA": appData},
			nil, "*", []string{userFile}},
		{"sum.golang.org stays public", map[string]string{"GOSUMDB": "sum.golang.org", "GOPRIVATE": "a.example", "APPDATA": appData},
			nil, "a.example", []string{userFile}},
		{"sum.golang.org through a mirror stays public", map[string]string{"GOSUMDB": "sum.golang.org https://mirror.example/sumdb", "APPDATA": appData},
			nil, "", []string{userFile}},
		{"sum.golang.google.cn is sum.golang.org through a mirror", map[string]string{"GOSUMDB": "sum.golang.google.cn", "APPDATA": appData},
			nil, "", []string{userFile}},
		{"the environment's GOSUMDB wins over the file's", map[string]string{"GOSUMDB": "sum.golang.org", "APPDATA": appData},
			map[string]string{userFile: "GOSUMDB=off\n"}, "", []string{userFile}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := &fakeEnv{vars: c.vars, files: c.files}
			if got := GoPrivate(f.getenv, f.readFile); got != c.want {
				t.Errorf("GoPrivate = %q, want %q", got, c.want)
			}
			if !slices.Equal(f.asked, c.read) {
				t.Errorf("read %q, want %q", f.asked, c.read)
			}
		})
	}
}

// A module made private with `go env -w GOPRIVATE=...` is never public, so milestone 3b never
// sends it to OSV.
func TestGoEnvFilePrivateModuleIsNotPublic(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "app"), 0o700)
	os.WriteFile(filepath.Join(root, "app", "go.sum"),
		[]byte("git.corp.example/team/lib v1.0.0 h1:x=\ngolang.org/x/sys v0.30.0 h1:y=\n"), 0o600)
	appData := t.TempDir()
	os.MkdirAll(filepath.Join(appData, "go"), 0o700)
	os.WriteFile(filepath.Join(appData, "go", "env"), []byte("GOPRIVATE=git.corp.example\n"), 0o600)
	getenv := func(k string) string {
		if k == "APPDATA" {
			return appData
		}
		return ""
	}
	r := Lockfiles{Roots: []string{root}, GoPrivate: GoPrivate(getenv, os.ReadFile)}.Read(context.Background())
	if r.Err != "" || r.Count != 2 {
		t.Fatalf("Err=%q Count=%d", r.Err, r.Count)
	}
	m := byName(r.Items)
	if m["git.corp.example/team/lib"].Public {
		t.Fatal("a module named private in the go env file is marked public")
	}
	if !m["golang.org/x/sys"].Public {
		t.Fatal("a public module must stay public")
	}
}

// With GOSUMDB=off every Go module is private, the public ones included: milestone 3b sends none
// of them to OSV (plan review security F5).
func TestGoSumDBOffMakesEveryModulePrivate(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "app"), 0o700)
	os.WriteFile(filepath.Join(root, "app", "go.sum"),
		[]byte("gitlab.corp.example/team/lib v1.0.0 h1:x=\ngolang.org/x/sys v0.30.0 h1:y=\n"), 0o600)
	f := &fakeEnv{vars: map[string]string{"GOSUMDB": "off"}}
	r := Lockfiles{Roots: []string{root}, GoPrivate: GoPrivate(f.getenv, f.readFile)}.Read(context.Background())
	if r.Err != "" || r.Count != 2 || len(r.Items) != 2 {
		t.Fatalf("Err=%q Count=%d items=%d", r.Err, r.Count, len(r.Items))
	}
	for _, it := range r.Items {
		if it.Public {
			t.Errorf("%s is public with GOSUMDB=off", it.Name)
		}
	}
}

func TestPipPrivateIndex(t *testing.T) {
	appData := filepath.FromSlash("C:/fake/Roaming")
	programData := filepath.FromSlash("C:/fake/ProgramData")
	home := filepath.FromSlash("C:/fake/home")
	userIni := filepath.Join(appData, "pip", "pip.ini")
	legacyIni := filepath.Join(home, "pip", "pip.ini")
	machineIni := filepath.Join(programData, "pip", "pip.ini")
	cases := []struct {
		name  string
		vars  map[string]string
		files map[string]string
		errs  map[string]error
		want  bool
	}{
		{"nothing configured", nil, nil, nil, false},
		{"PIP_INDEX_URL pypi.org", map[string]string{"PIP_INDEX_URL": "https://pypi.org/simple"}, nil, nil, false},
		{"PIP_INDEX_URL elsewhere", map[string]string{"PIP_INDEX_URL": "https://nexus.corp.example/simple"}, nil, nil, true},
		{"PIP_INDEX_URL host only starts with pypi.org", map[string]string{"PIP_INDEX_URL": "https://pypi.org.corp.example/simple"}, nil, nil, true},
		{"PIP_EXTRA_INDEX_URL", map[string]string{"PIP_EXTRA_INDEX_URL": "https://x.example/simple"}, nil, nil, true},
		{"PIP_FIND_LINKS", map[string]string{"PIP_FIND_LINKS": "D:/wheels"}, nil, nil, true},
		{"PIP_TRUSTED_HOST", map[string]string{"PIP_TRUSTED_HOST": "nexus.corp.example"}, nil, nil, true},
		{"PIP_NO_INDEX", map[string]string{"PIP_NO_INDEX": "1"}, nil, nil, true},
		{"user pip.ini no-index", nil, map[string]string{userIni: "[global]\nno-index = true\n"}, nil, true},
		{"user pip.ini index-url elsewhere", nil, map[string]string{userIni: "[global]\nindex-url = https://nexus.corp.example/simple\n"}, nil, true},
		{"user pip.ini index-url pypi.org", nil, map[string]string{userIni: "[global]\nindex-url = https://pypi.org/simple\n"}, nil, false},
		{"legacy pip.ini extra-index-url", nil, map[string]string{legacyIni: "[install]\nextra-index-url=https://x.example/simple\n"}, nil, true},
		{"machine-wide pip.ini, underscore and colon", nil, map[string]string{machineIni: "[global]\nINDEX_URL: https://nexus.corp.example/simple\n"}, nil, true},
		{"PIP_CONFIG_FILE", map[string]string{"PIP_CONFIG_FILE": "D:/cfg/pip.conf"}, map[string]string{"D:/cfg/pip.conf": "[global]\nfind-links = D:/wheels\n"}, nil, true},
		{"multi-line extra-index-url", nil, map[string]string{userIni: "[global]\nextra-index-url =\n    https://a.example/simple\n"}, nil, true},
		{"comments and other keys", nil, map[string]string{userIni: "# index-url = https://nexus.corp.example\n; extra-index-url = x\n[global]\ntimeout = 60\n"}, nil, false},
		{"a pip.ini that cannot be read counts as private", nil, nil, map[string]error{userIni: &fs.PathError{Op: "open", Path: userIni, Err: errors.New("Access is denied.")}}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			vars := map[string]string{"APPDATA": appData, "PROGRAMDATA": programData, "USERPROFILE": home}
			for k, v := range c.vars {
				vars[k] = v
			}
			f := &fakeEnv{vars: vars, files: c.files, errs: c.errs}
			if got := PipPrivateIndex(f.getenv, f.readFile); got != c.want {
				t.Errorf("PipPrivateIndex = %v, want %v (read %q)", got, c.want, f.asked)
			}
		})
	}
}

// pip set to another index makes every requirements*.txt package private; uv.lock records each
// package's index itself, so it is unaffected.
func TestPipPrivateIndexMakesRequirementsPrivate(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "app"), 0o700)
	os.WriteFile(filepath.Join(root, "app", "requirements.txt"), []byte("requests==2.32.3\n"), 0o600)
	os.WriteFile(filepath.Join(root, "app", "uv.lock"), lock(t, "uv.lock"), 0o600)
	for _, private := range []bool{false, true} {
		r := Lockfiles{Roots: []string{root}, PipPrivateIndex: private}.Read(context.Background())
		m := byName(r.Items)
		if r.Err != "" || len(m) == 0 {
			t.Fatalf("PipPrivateIndex %v: Err=%q items=%d", private, r.Err, len(m))
		}
		if m["requests"].Public == private {
			t.Errorf("PipPrivateIndex %v: requests Public = %v", private, m["requests"].Public)
		}
		if !m["httpx"].Public {
			t.Errorf("PipPrivateIndex %v: uv.lock's httpx (from pypi.org, recorded in the lock) must stay public", private)
		}
	}
}

// A requirements file that can make pip install from anywhere but pypi.org is private as a whole
// (Review Focus 3). The host is parsed, so pypi.org.corp.example is not pypi.org.
func TestParseRequirementsPrivateIndexOptions(t *testing.T) {
	cases := []struct {
		option  string
		private bool
	}{
		{"", false},
		{"--index-url https://pypi.org/simple", false},
		{"-i https://pypi.org/simple", false},
		{"--index-url https://pypi.org.corp.example/simple", true},
		{"-i https://pypi.org.corp.example/simple", true},
		{"--index-url=https://nexus.corp.example/simple", true},
		{"--index-url https://pypi.org@corp.example/simple", true},
		{"-ihttps://nexus.corp.example/simple", true},
		{"--extra-index-url https://x.example/simple", true},
		{"--extra-index-url=https://x.example/simple", true},
		{"--find-links ./wheels", true},
		{"-f ./wheels", true},
		{"--trusted-host nexus.corp.example", true},
		{"-r base.txt", false},
		{"--require-hashes", false},
		{"-e ./local-pkg", false},
	}
	for _, c := range cases {
		items, n, _, err := parseRequirements([]byte(c.option + "\nrequests==2.32.3\n"))
		if err != nil || n != 1 || len(items) != 1 {
			t.Fatalf("%q: n=%d err=%v", c.option, n, err)
		}
		if items[0].Public == c.private {
			t.Errorf("%q: Public = %v, want %v", c.option, items[0].Public, !c.private)
		}
	}
}
