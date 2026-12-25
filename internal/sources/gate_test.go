package sources

import (
	"strings"
	"testing"

	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/translate"
)

func failedReaders(readers ...string) map[string]bool {
	m := map[string]bool{}
	for _, r := range readers {
		m[r] = true
	}
	return m
}

func TestNormalizeKeepsGateNamesMatchable(t *testing.T) {
	if got := translate.Normalize("Python 3.12.1 (64-bit)"); got != "python" {
		t.Fatalf(`Normalize("Python 3.12.1 (64-bit)") = %q, want "python"`, got)
	}
	if got := translate.Normalize("Sandboxie-Plus v1.14.1 (64-bit)"); got != "sandboxie-plus" {
		t.Fatalf(`Normalize("Sandboxie-Plus v1.14.1 (64-bit)") = %q, want "sandboxie-plus"`, got)
	}
}

// Milestone 3e, Task 12 (Question 59): the undecided cases of the removed Needed tests, through
// GateItems' second result. A gate fails toward undecided when a reader that decides it failed; a
// setting is the user's choice and never undecided.
func TestGateItemsUndecided(t *testing.T) {
	vpn := Gate{WingetIDs: []string{"Acme.VPN"}, ProgramNames: []string{"Acme VPN"}}
	py := Gate{ProgramNames: []string{"python"}}
	cc := Gate{Readers: []string{"claude_code"}}
	pkg := Gate{Packages: []string{"npm:@Acme/SDK"}}
	phone := Gate{Setting: "phone_bulletins:samsung"}
	store := Gate{StoreApps: []string{"PythonSoftwareFoundation.Python"}}
	family := Gate{StoreFamilies: []string{"Acme.App_abcdefghijklm"}}
	for _, c := range []struct {
		name   string
		g      Gate
		failed map[string]bool
		want   bool
	}{
		{"winget failed", vpn, failedReaders("winget"), true},
		{"programs failed", py, failedReaders("programs"), true},
		{"lockfiles failed", pkg, failedReaders("lockfiles"), true},
		{"listed reader failed", cc, failedReaders("claude_code"), true},
		{"store reader failed, store apps", store, failedReaders("store_apps"), true},
		{"store reader failed, store families", family, failedReaders("store_apps"), true},
		{"a reader that does not decide failed", vpn, failedReaders("lockfiles", "claude_code"), false},
		{"a setting never fails toward undecided", phone, failedReaders("winget", "programs", "lockfiles"), false},
		{"nothing failed", vpn, nil, false},
	} {
		if _, undecided := GateItems(c.g, nil, nil, c.failed); undecided != c.want {
			t.Errorf("%s: undecided %v, want %v", c.name, undecided, c.want)
		}
	}
}

const goodGitHub = `{"id": "g", "name": "G", "outlet": "G", "url": "https://api.example.com/repos/{repo}/advisories",
  "type": "github_advisories", "role": "exact", "cadence_days": 0, "min_items": 0, "licence": "unknown",
  "parse": {"id": "ghsa_id"}, "repos": ["a/b", "c/d"]}`

func withField(entry, field string) string {
	return strings.Replace(entry, `"licence"`, field+`, "licence"`, 1)
}

func TestRepoGateKeysMayCarryALabel(t *testing.T) {
	list, err := Parse(doc(withField(goodGitHub, `"repo_when_installed": {"a/b": {"readers": ["claude_code"]}, "a/b#desktop": {"store_families": ["Acme.App_abcdefghijklm"], "advisory_packages": ["Acme App"]}}`)))
	if err != nil || len(list[0].RepoWhenInstalled) != 2 || RepoOf("a/b#desktop") != "a/b" || RepoOf("a/b") != "a/b" {
		t.Fatalf("err %v list %+v", err, list) // the list, not list[0]: a refused key leaves it empty
	}
	for _, bad := range []string{`"a/b#Desktop"`, `"a/b#"`, `"e/f#x"`, `"a/b#two#labels"`} { // upper case, empty, a repo not in repos, two labels
		if _, err := Parse(doc(withField(goodGitHub, `"repo_when_installed": {`+bad+`: {"readers": ["claude_code"]}}`))); err == nil {
			t.Errorf("key %s accepted", bad)
		}
	}
}

func TestGateItemsStoreFamiliesAndSparse(t *testing.T) {
	items := []inventory.Item{
		{Kind: inventory.KindStoreApp, Name: "Claude", ID: "Claude", Version: "3.6556.1.0", Extra: map[string]string{"family": "Claude_pzs8sxrjxfjjc"}},
		{Kind: inventory.KindStoreApp, Name: "ClaudeOther", ID: "ClaudeOther", Version: "1.0.0.0", Extra: map[string]string{"family": "ClaudeOther_pzs8sxrjxfjjc"}},
		{Kind: inventory.KindStoreApp, Name: "NotepadPlusPlus", ID: "NotepadPlusPlus", Version: "1.0.0.0", Extra: map[string]string{"family": "NotepadPlusPlus_2247w0b46hfww", "sparse": "1"}},
	}
	for _, c := range []struct {
		name string
		g    Gate
		hits int
	}{
		{"family, exact and case-insensitive", Gate{StoreFamilies: []string{"claude_PZS8SXRJXFJJC"}}, 1},
		{"a family is never a prefix", Gate{StoreFamilies: []string{"Claude_pzs8sxrjxfjj"}}, 0},
		{"a sparse package is never a hit by prefix", Gate{StoreApps: []string{"NotepadPlusPlus"}}, 0},
		{"a sparse package is never a hit by family", Gate{StoreFamilies: []string{"NotepadPlusPlus_2247w0b46hfww"}}, 0},
		{"a name prefix still works", Gate{StoreApps: []string{"Claude"}}, 2},
	} {
		if hits, _ := GateItems(c.g, items, nil, nil); len(hits) != c.hits {
			t.Errorf("%s: %d hits, want %d", c.name, len(hits), c.hits)
		}
	}
	for name, g := range map[string]Gate{"empty family": {StoreFamilies: []string{""}}, "no hash": {StoreFamilies: []string{"Claude"}}, "short hash": {StoreFamilies: []string{"Claude_abc"}}} {
		if g.validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if (Gate{StoreFamilies: []string{"Claude_pzs8sxrjxfjjc"}}).validate() != nil {
		t.Fatal("a family alone names something")
	}
	// the Store reader failed: a family gate cannot say the product is absent
	if _, undecided := GateItems(Gate{StoreFamilies: []string{"Claude_pzs8sxrjxfjjc"}}, nil, nil, map[string]bool{"store_apps": true}); !undecided {
		t.Fatal("a family gate with the Store reader failed is undecided")
	}
}

func TestParseGates(t *testing.T) {
	list, err := Parse(doc(
		withField(good, `"when_installed": {"winget_ids": ["Acme.VPN"], "program_names": ["acme vpn"]}`),
		withField(goodGitHub, `"repo_when_installed": {"a/b": {"readers": ["claude_code"]}}`),
	))
	if err != nil || list[0].WhenInstalled.WingetIDs[0] != "Acme.VPN" || list[1].RepoWhenInstalled["a/b"].Readers[0] != "claude_code" {
		t.Fatalf("valid gates: %+v, err %v", list, err)
	}
	cases := map[string]string{
		"empty gate":                         withField(good, `"when_installed": {}`),
		"empty entry":                        withField(good, `"when_installed": {"winget_ids": [""]}`),
		"a name that is only a tag":          withField(good, `"when_installed": {"program_names": ["(64-bit)"]}`),
		"package without ecosystem":          withField(good, `"when_installed": {"packages": ["sdk"]}`),
		"bad setting":                        withField(good, `"when_installed": {"setting": "phone:samsung"}`),
		"setting in upper case":              withField(good, `"when_installed": {"setting": "phone_bulletins:Samsung"}`),
		"misspelt gate field":                withField(good, `"when_installed": {"wingetids": ["Acme.VPN"]}`),
		"repo gate on rss":                   withField(good, `"repo_when_installed": {"a/b": {"readers": ["claude_code"]}}`),
		"repo gate not in repos":             withField(goodGitHub, `"repo_when_installed": {"e/f": {"readers": ["claude_code"]}}`),
		"empty repo gate":                    withField(goodGitHub, `"repo_when_installed": {"a/b": {}}`),
		"source gate on github":              withField(goodGitHub, `"when_installed": {"readers": ["claude_code"]}`),
		"advisory_packages on a source gate": withField(good, `"when_installed": {"winget_ids": ["Acme.VPN"], "advisory_packages": ["p"]}`),
	}
	for name, entry := range cases {
		if _, err := Parse(doc(entry)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The three gate kinds of milestone 3c, as sources.json writes them (Parse refuses unknown fields).
	list, err = Parse(doc(withField(goodGitHub, `"repo_when_installed": {"a/b": {"store_apps": ["Acme.App"], "version_unknown": true, "advisory_packages": ["@acme/cli"]}}`)))
	if err != nil {
		t.Fatal(err)
	}
	if g := list[0].RepoWhenInstalled["a/b"]; g.StoreApps[0] != "Acme.App" || !g.VersionUnknown || g.AdvisoryPackages[0] != "@acme/cli" {
		t.Fatalf("new gate fields: %+v", g)
	}
}

func TestGateItems(t *testing.T) {
	items := []inventory.Item{
		{Kind: inventory.KindWingetPackage, Name: "Git.Git", ID: "Git.Git", Version: "2.55.0.3"},
		{Kind: inventory.KindProgram, Name: "Git", Publisher: "The Git Development Community", Version: "2.55.0.3"},
		{Kind: inventory.KindProgram, Name: "GitHub Desktop", Publisher: "GitHub, Inc.", Version: "3.6.3"},
		{Kind: inventory.KindStoreApp, Name: "PythonSoftwareFoundation.Python.3.14", ID: "PythonSoftwareFoundation.Python.3.14", Version: "3.14.2032.0"},
		{Kind: inventory.KindPackage, Name: "lodash", Ecosystem: "npm", Version: "4.17.21", Public: true},
	}
	byReader := map[string][]inventory.Item{"claude_code": {{Kind: inventory.KindClaudeCode, Name: "claude-code", Version: "2.1.304"}}}
	for _, c := range []struct {
		name   string
		g      Gate
		failed map[string]bool
		hits   int
		undec  bool
	}{
		{"winget id, case-insensitive", Gate{WingetIDs: []string{"git.git"}}, nil, 1, false},
		{"program name: equal, not a sloppy prefix (GitHub Desktop is not git)", Gate{ProgramNames: []string{"git"}}, nil, 1, false},
		{"program name with a space continues", Gate{ProgramNames: []string{"github desktop"}}, nil, 1, false},
		{"store app by prefix", Gate{StoreApps: []string{"PythonSoftwareFoundation.Python"}}, nil, 1, false},
		{"store app, case-insensitive", Gate{StoreApps: []string{"pythonsoftwarefoundation.python.3.14"}}, nil, 1, false},
		{"a program gate does not see a store app", Gate{ProgramNames: []string{"python"}}, nil, 0, false},
		{"reader", Gate{Readers: []string{"claude_code"}}, nil, 1, false},
		{"package", Gate{Packages: []string{"NPM:lodash"}}, nil, 1, false},
		{"two kinds, two hits", Gate{WingetIDs: []string{"git.git"}, ProgramNames: []string{"git"}}, nil, 2, false},
		{"the programs reader failed: undecided", Gate{ProgramNames: []string{"git"}}, map[string]bool{"programs": true}, 1, true},
		{"the store reader failed: undecided", Gate{StoreApps: []string{"X"}}, map[string]bool{"store_apps": true}, 0, true},
		{"another reader failed: decided", Gate{WingetIDs: []string{"git.git"}}, map[string]bool{"programs": true}, 1, false},
	} {
		hits, undec := GateItems(c.g, items, byReader, c.failed)
		if len(hits) != c.hits || undec != c.undec {
			t.Errorf("%s: %d hits, undecided %v; want %d, %v", c.name, len(hits), undec, c.hits, c.undec)
		}
	}
}

func TestGateValidateNewFields(t *testing.T) {
	for name, g := range map[string]Gate{
		"version_unknown alone":   {VersionUnknown: true},
		"advisory_packages alone": {AdvisoryPackages: []string{"x"}},
		"empty store app":         {StoreApps: []string{""}},
		"empty advisory package":  {WingetIDs: []string{"a.b"}, AdvisoryPackages: []string{""}},
	} {
		if g.validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := (Gate{StoreApps: []string{"PythonSoftwareFoundation.Python"}, VersionUnknown: true}).validate(); err != nil {
		t.Fatal(err)
	}
}
