package inventory

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func lock(t *testing.T, name string) []byte { return fixture(t, filepath.Join("locks", name)) }

func byName(items []Item) map[string]Item {
	m := map[string]Item{}
	for _, it := range items {
		m[it.Name] = it
	}
	return m
}

func TestParseNpmLockMarksPrivateEntries(t *testing.T) {
	items, n, err := parseNpmLock(lock(t, "package-lock.json"))
	if err != nil || n != 5 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	m := byName(items)
	if !m["axios"].Public || !m["@scope/lib"].Public || m["axios"].Version != "1.7.2" {
		t.Fatalf("public registry packages wrong: %+v", m)
	}
	for _, private := range []string{"my-private-bot", "local-helper", "from-git"} {
		if m[private].Public {
			t.Fatalf("%s must NEVER be public (it would be sent to OSV)", private)
		}
	}
}

// npm workspaces put member folders in "packages" with no node_modules/ in the key. A short key
// once sliced out of range and panicked the whole run (final review, 2026-10-14).
func TestParseNpmLockWorkspaceMembersArePrivateAndDoNotPanic(t *testing.T) {
	b := []byte(`{"lockfileVersion":3,"packages":{
		"":{"name":"mono","version":"1.0.0"},
		"apps/web":{"name":"web","version":"0.1.0"},
		"packages/core":{"version":"0.2.0"},
		"node_modules/axios":{"version":"1.7.2","resolved":"https://registry.npmjs.org/axios/-/axios-1.7.2.tgz"}}}`)
	items, n, err := parseNpmLock(b)
	if err != nil || n != 4 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	m := byName(items)
	if m["web"].Public || m["packages/core"].Public || m["packages/core"].Version != "0.2.0" {
		t.Fatalf("workspace members must be private and keep their folder name: %+v", m)
	}
	if !m["axios"].Public {
		t.Fatalf("registry dependency must stay public: %+v", m["axios"])
	}
}

func TestParseUvLockMarksEditableAndPrivateRegistry(t *testing.T) {
	items, n, err := parseUvLock(lock(t, "uv.lock"))
	if err != nil || n != 3 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	m := byName(items)
	if !m["httpx"].Public || m["httpx"].Version != "0.28.1" || m["httpx"].Ecosystem != "PyPI" {
		t.Fatalf("httpx = %+v", m["httpx"])
	}
	if m["private-app"].Public || m["private-tool"].Public {
		t.Fatal("the root project and private-registry packages must never be public")
	}
}

func TestParseRequirementsPinnedOnly(t *testing.T) {
	items, n, unpinned, err := parseRequirements(lock(t, "requirements.txt"))
	if err != nil || n != 2 || unpinned != 1 {
		t.Fatalf("n=%d unpinned=%d err=%v", n, unpinned, err)
	}
	m := byName(items)
	if m["requests"].Version != "2.32.3" || !m["requests"].Public {
		t.Fatalf("requests = %+v (name must be lowercased, extras and markers dropped)", m["requests"])
	}
}

func TestParseCargoLock(t *testing.T) {
	items, n, err := parseCargoLock(lock(t, "Cargo.lock"))
	if err != nil || n != 2 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	m := byName(items)
	if !m["serde"].Public || m["my-crate"].Public {
		t.Fatalf("got %+v", m)
	}
}

func TestParseGoSumSkipsGoModLines(t *testing.T) {
	items, n, err := parseGoSum(lock(t, "go.sum"))
	if err != nil || n != 1 || items[0].Name != "golang.org/x/sys" || items[0].Version != "v0.30.0" {
		t.Fatalf("items=%+v n=%d err=%v", items, n, err)
	}
}

func TestLockfileWalkSkipsLinksSkipFoldersAndDepth(t *testing.T) {
	root := t.TempDir()
	write := func(data []byte, parts ...string) {
		p := filepath.Join(append([]string{root}, parts...)...)
		os.MkdirAll(filepath.Dir(p), 0o700)
		os.WriteFile(p, data, 0o600)
	}
	write(lock(t, "package-lock.json"), "proj", "package-lock.json")
	write(lock(t, "package-lock.json"), "proj", "node_modules", "x", "package-lock.json") // skip folder
	write(lock(t, "uv.lock"), "a", "b", "c", "d", "e", "f", "g", "h", "uv.lock")          // deeper than 6
	write([]byte("{not json"), "bad", "package-lock.json")                                // found, not parsed: not a unit
	// A junction loop back to the root (mklink /J needs no admin rights).
	loop := filepath.Join(root, "proj", "loop")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", loop, root).CombinedOutput(); err != nil {
		t.Logf("could not create junction (%v: %s); link check not exercised", err, out)
	}
	r := Lockfiles{Roots: []string{root}}.Read(context.Background())
	if r.Err != "" || r.Count != 5 {
		t.Fatalf("Err=%q Count=%d (want only proj/package-lock.json's 5 entries)", r.Err, r.Count)
	}
	if r.Units != 1 || r.Skipped["unparseable lockfile"] != 1 { // Question 43: units are lockfiles parsed
		t.Fatalf("Units=%d Skipped=%v, want 1 lockfile parsed and the bad one counted", r.Units, r.Skipped)
	}
	if _, err := os.Lstat(loop); err == nil && r.Skipped["link not followed"] != 1 {
		t.Fatalf("junction was not skipped: %v", r.Skipped)
	}
}

// Milestone 3e, Task 13 (Question 61; found by 3d's Task 21 osv-preview): a folder named testdata
// holds test data, not dependencies (this repo's own fixtures reached OSV): the walk skips it, for
// lockfiles and for project environments alike.
func TestWalkSkipsTestdata(t *testing.T) {
	root := t.TempDir()
	for _, p := range [][]string{{"app"}, {"app", "internal", "testdata", "locks"}} {
		dir := filepath.Join(append([]string{root}, p...)...)
		os.MkdirAll(dir, 0o700)
		os.WriteFile(filepath.Join(dir, "package-lock.json"), lock(t, "package-lock.json"), 0o600)
	}
	if r := (Lockfiles{Roots: []string{root}}).Read(context.Background()); r.Err != "" || r.Units != 1 {
		t.Fatalf("Units %d (want only app's lockfile) Err %q", r.Units, r.Err)
	}
	venv := venvDir(t, filepath.Join(root, "app", "testdata", "env", ".venv"))
	os.WriteFile(filepath.Join(venv, "pyvenv.cfg"), []byte("home = x\n"), 0o600)
	distInfo(t, site(t, venv), "a-1.0.dist-info", "pip", false)
	top := t.TempDir()
	if res := (PythonEnvs{Home: top, AppData: top, LocalAppData: top, Roots: []string{root}}).Read(context.Background()); res.Present || res.Units != 0 {
		t.Fatalf("a .venv under testdata was read: %+v", res)
	}
}

// Review Focus 1, Question 42: a lockfile found but not read (locked, or not parseable) is counted
// in Unread, so the runner resolves nothing from this reader this run.
func TestLockfilesCountUnread(t *testing.T) {
	root := t.TempDir()
	for _, p := range []string{"good", "bad"} {
		os.MkdirAll(filepath.Join(root, p), 0o700)
	}
	os.WriteFile(filepath.Join(root, "good", "package-lock.json"), lock(t, "package-lock.json"), 0o600)
	os.WriteFile(filepath.Join(root, "bad", "package-lock.json"), []byte("{not json"), 0o600)
	r := Lockfiles{Roots: []string{root}}.Read(context.Background())
	sum := r.Skipped["unreadable lockfile"] + r.Skipped["unparseable lockfile"] + r.Skipped["unreadable path"]
	if r.Err != "" || sum == 0 || r.Unread != sum {
		t.Fatalf("Unread=%d, want %d (Skipped %v)", r.Unread, sum, r.Skipped)
	}
	// control: every lockfile read leaves nothing unread
	os.Remove(filepath.Join(root, "bad", "package-lock.json"))
	if r := (Lockfiles{Roots: []string{root}}).Read(context.Background()); r.Unread != 0 || r.Count == 0 {
		t.Fatalf("control: Unread=%d Count=%d", r.Unread, r.Count)
	}
}

// The user's own Go modules (same owner as any go.mod found under the roots, or GOPRIVATE) must
// never be public: public modules are sent to OSV (spec §2.3, final review 2026-10-14).
func TestGoSumOwnModulesArePrivate(t *testing.T) {
	root := t.TempDir()
	write := func(data string, parts ...string) {
		p := filepath.Join(append([]string{root}, parts...)...)
		os.MkdirAll(filepath.Dir(p), 0o700)
		os.WriteFile(p, []byte(data), 0o600)
	}
	write("module github.com/someowner/tool-a\n\ngo 1.27\n", "a", "go.mod")
	write("github.com/someowner/secret-lib v1.0.0 h1:x=\n"+
		"golang.org/x/sys v0.30.0 h1:y=\n"+
		"example.corp/team/lib v0.1.0 h1:z=\n", "b", "go.sum")
	r := Lockfiles{Roots: []string{root}, GoPrivate: "example.corp/*"}.Read(context.Background())
	if r.Err != "" || r.Count != 3 {
		t.Fatalf("Err=%q Count=%d", r.Err, r.Count)
	}
	m := byName(r.Items)
	if m["github.com/someowner/secret-lib"].Public || m["example.corp/team/lib"].Public {
		t.Fatalf("own / GOPRIVATE modules marked public: %+v", m)
	}
	if !m["golang.org/x/sys"].Public {
		t.Fatalf("a public module must stay public: %+v", m["golang.org/x/sys"])
	}
}

// A project root that is itself a junction (code moved to another drive, OneDrive avoided) is the
// folder the user named, so it is read; links below it are still never followed (spec §4.2). A
// root walked as a link read nothing and failed below_floor every run, naming the wrong cause
// (final review, Important 1). mklink /J needs no admin rights, so the junction is required.
func TestLockfilesRootThatIsAJunctionIsRead(t *testing.T) {
	target := t.TempDir()
	os.MkdirAll(filepath.Join(target, "proj"), 0o700)
	os.WriteFile(filepath.Join(target, "proj", "package-lock.json"), lock(t, "package-lock.json"), 0o600)
	loop := filepath.Join(target, "proj", "loop")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", loop, target).CombinedOutput(); err != nil {
		t.Fatalf("could not create the nested junction (%v: %s)", err, out)
	}
	root := filepath.Join(t.TempDir(), "code")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", root, target).CombinedOutput(); err != nil {
		t.Fatalf("could not create the root junction (%v: %s)", err, out)
	}
	r := Lockfiles{Roots: []string{root}}.Read(context.Background())
	if r.Err != "" || !r.Present || r.Count != 5 {
		t.Fatalf("Err=%q Present=%v Count=%d (want proj/package-lock.json's 5 entries through the root junction)", r.Err, r.Present, r.Count)
	}
	if r.Skipped["link not followed"] != 1 {
		t.Fatalf("the nested junction must still be skipped, once: %v", r.Skipped)
	}
}

func TestLockfilesMissingRootIsNotPresent(t *testing.T) {
	r := Lockfiles{Roots: []string{filepath.Join(t.TempDir(), "nope")}}.Read(context.Background())
	if r.Present || r.Err != "" {
		t.Fatalf("got %+v", r)
	}
}

func TestPublicNeverIncludesRootProjectAnywhere(t *testing.T) {
	for _, f := range []string{"package-lock.json", "uv.lock", "Cargo.lock"} {
		var items []Item
		switch f {
		case "package-lock.json":
			items, _, _ = parseNpmLock(lock(t, f))
		case "uv.lock":
			items, _, _ = parseUvLock(lock(t, f))
		case "Cargo.lock":
			items, _, _ = parseCargoLock(lock(t, f))
		}
		for _, it := range items {
			if it.Public && (strings.Contains(it.Name, "private") || it.Name == "private-app" || it.Name == "my-crate") {
				t.Fatalf("%s: private project %q marked public", f, it.Name)
			}
		}
	}
}

// One package in two projects is one item, and it keeps both folders: a set-aside must end when
// another project has it (the set-aside plan's final review, C1).
func TestLockfilesKeepEveryCopy(t *testing.T) {
	root := t.TempDir()
	lockfile := `{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/lodash":{"version":"4.17.20","resolved":"https://registry.npmjs.org/lodash.tgz"},` +
		`"node_modules/x/node_modules/lodash":{"version":"4.17.20","resolved":"https://registry.npmjs.org/lodash.tgz"}}}`
	var want []string
	for _, dir := range []string{"aproj", "bproj", "cproj"} {
		p := filepath.Join(root, dir, "package-lock.json")
		os.MkdirAll(filepath.Dir(p), 0o700)
		os.WriteFile(p, []byte(lockfile), 0o600)
		want = append(want, p)
	}
	it := byName(Lockfiles{Roots: []string{root}}.Read(context.Background()).Items)["lodash"]
	if !slices.Equal(it.Copies(), want) || it.Source != want[0] {
		t.Errorf("got %q (source %q), want %q", it.Copies(), it.Source, want)
	}
	if got := (Item{Source: "x"}).Copies(); !slices.Equal(got, []string{"x"}) {
		t.Errorf("an item with one copy: %q", got)
	}
}

// putAll writes files (relative path to text) under a new folder and returns it.
func putAll(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, text := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func readLocks(root string) Result {
	return Lockfiles{Roots: []string{root}}.Read(context.Background())
}

// R11 (2026-12-25): GitHub Desktop makes a folder named GitHub, and a beginner's code folder has no
// lockfile. Neither is a reader that broke, and every scan failed on them.
func TestCodeFolderWithoutLockfile(t *testing.T) {
	for name, files := range map[string]map[string]string{"empty": {}, "scripts": {"hello/hello.py": "print(1)", "readme.md": "x"}} {
		if r := readLocks(putAll(t, files)); r.Present || r.Err != "" || r.Unread != 0 {
			t.Errorf("%s: %+v", name, r)
		} else if v, _ := Evaluate(r, Floors{}, nil, now); v.Status != "not_present" {
			t.Errorf("%s: %+v", name, v)
		}
	}
}

func TestLastProjectDeleted(t *testing.T) {
	fl := Floors{"lockfiles": {Min: 207, SetFrom: 414, SetAt: "2026-10-15T07:00:00Z", Units: 9}}
	if v, _ := Evaluate(readLocks(putAll(t, map[string]string{"notes.txt": "x"})), fl, map[string]int{"lockfiles": 414}, now); v.Status != "not_present" {
		t.Fatalf("%+v", v)
	}
}

// The one lockfile there is cannot be read: that is not "no lockfile".
func TestUnreadableFolderStillFails(t *testing.T) {
	r := readLocks(putAll(t, map[string]string{"app/package-lock.json": "{not json"}))
	if !r.Present || r.Empty || r.Unread != 1 {
		t.Fatalf("%+v", r)
	}
	if v, _ := Evaluate(r, Floors{}, nil, now); v.Status != "below_floor" {
		t.Fatalf("%+v", v)
	}
}

func TestLockfileThatListsNothing(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"only unpinned lines": {"a/requirements.txt": "requests\nflask>=2\n"}, "a blank requirements file": {"a/requirements.txt": "# nothing yet\n"},
		"an empty go.sum": {"a/go.sum": ""}, "a go.sum of go.mod lines": {"a/go.sum": "golang.org/x/sys v0.1.0/go.mod h1:x=\n"},
		"npm with no packages": {"a/package-lock.json": `{"lockfileVersion": 3, "packages": {}}`},
	} {
		r := readLocks(putAll(t, files))
		if v, _ := Evaluate(r, Floors{}, nil, now); v.Status != "empty" || r.Unread != 0 {
			t.Errorf("%s: %+v (unread %d)", name, v, r.Unread)
		}
	}
	// A file that says something PatchSeer does not understand lists nothing it can vouch for.
	for name, files := range map[string]map[string]string{
		"npm without its list": {"a/package-lock.json": `{"lockfileVersion": 3}`}, "a go.sum in another form": {"a/go.sum": "golang.org/x/sys=v0.1.0\n"},
		"one empty, one unread": {"a/requirements.txt": "requests\n", "b/package-lock.json": "{"},
	} {
		r := readLocks(putAll(t, files))
		if v, _ := Evaluate(r, Floors{}, nil, now); v.Status != "below_floor" || r.Unread != 1 {
			t.Errorf("%s: %+v (unread %d)", name, v, r.Unread)
		}
	}
}

// npm 6 and older wrote lockfileVersion 1: a tree of dependencies instead of a list (final review, 2026-12-25).
func TestNpmLockVersionOne(t *testing.T) {
	items, n, err := parseNpmLock([]byte(`{"name": "my-app", "version": "1.0.0", "lockfileVersion": 1, "requires": true, "dependencies": {
		"lodash": {"version": "4.17.20", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz", "integrity": "x"},
		"a": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "requires": {"lodash": "^3.0.0"},
			"dependencies": {"lodash": {"version": "3.0.0", "resolved": "https://registry.npmjs.org/lodash/-/lodash-3.0.0.tgz"}}},
		"other-name": {"version": "npm:real@2.0.0", "resolved": "https://registry.npmjs.org/real/-/real-2.0.0.tgz"},
		"scoped-name": {"version": "npm:@s/real@2.1.0", "resolved": "https://registry.npmjs.org/@s/real/-/real-2.1.0.tgz"},
		"corp": {"version": "1.0.0", "resolved": "https://npm.corp.example/corp.tgz"},
		"inside": {"version": "1.0.0", "bundled": true},
		"mine": {"version": "file:../mine"}, "git": {"version": "git+ssh://git@github.com/x/y.git#abc", "from": "x/y"}}}`))
	if err != nil || n != 10 {
		t.Fatalf("%d, %v", n, err)
	}
	var got []string
	for _, it := range items {
		if it.Public {
			got = append(got, it.Name+"@"+it.Version)
		}
	}
	slices.Sort(got)
	if want := []string{"@s/real@2.1.0", "a@1.0.0", "lodash@3.0.0", "lodash@4.17.20", "real@2.0.0"}; !slices.Equal(got, want) {
		t.Errorf("public %v, want %v", got, want)
	}
	// A project without a name or a dependency yet: a lockfile that lists nothing.
	r := readLocks(putAll(t, map[string]string{"a/package-lock.json": `{"lockfileVersion": 1}`}))
	if v, _ := Evaluate(r, Floors{}, nil, now); v.Status != "empty" || r.Unread != 0 {
		t.Errorf("%+v", v)
	}
	if _, _, err := parseNpmLock([]byte(`{"name": "x", "packages": {}}`)); err == nil {
		t.Error("no version at all: read")
	}
}

// One file that stays unreadable (a merge left its marks in it) does not fail every scan for good: after
// a day the rest is accepted, and the file still counts as unread.
func TestFileThatStaysUnreadable(t *testing.T) {
	r := readLocks(putAll(t, map[string]string{"app/package-lock.json": "<<<<<<< HEAD"}))
	fl := Floors{}
	var v Verdict
	for _, c := range []struct {
		hours int
		want  string
	}{{0, "below_floor"}, {23, "below_floor"}, {24, "ok"}, {30, "ok"}, {500, "ok"}} {
		if v, fl = Evaluate(r, fl, nil, now.Add(time.Duration(c.hours)*time.Hour)); v.Status != c.want || v.Unread != 1 {
			t.Fatalf("after %d hours: %+v", c.hours, v)
		}
	}
	if _, fl = Evaluate(shrunkLocks(3, 0), fl, nil, now.Add(501*time.Hour)); fl["lockfiles"].BelowSince != "" {
		t.Fatalf("mended: %+v", fl)
	}
	if v, _ = Evaluate(shrunkLocks(0, 0), fl, nil, now.Add(900*time.Hour)); v.Status != "below_floor" {
		t.Fatalf("nothing found and nothing unread stays a failure: %+v", v)
	}
}

func shrunkLocks(count, unread int) Result {
	return Result{Reader: "lockfiles", Present: true, Count: count, Unread: unread}
}
