package translate

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/advisory"
	"github.com/patchseer/patchseer/internal/inventory"
)

func TestVocabularyFromDropsNA(t *testing.T) {
	kev := []advisory.KEVEntry{{Vendor: "Notepad-plus-plus", Product: "Notepad++"}, {Vendor: "n/a", Product: "git"}, {Vendor: "Git", Product: "Git"}}
	recs := []advisory.CVERecord{{Products: []advisory.Product{{Vendor: "git-scm", Name: "git"}, {Vendor: "GitHub", Name: "Desktop"}, {Vendor: "Vendor", Name: "n/a"}, {Vendor: "", Name: "x"}}}}
	got := VocabularyFrom(kev, recs)
	want := []AdvisoryName{{"git", "git"}, {"git-scm", "git"}, {"github", "desktop"}, {"notepad-plus-plus", "notepad++"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestDraftSuggestsAdvisoryNamesFromTheVocabulary(t *testing.T) {
	vocab := []AdvisoryName{{"git", "git"}, {"git-scm", "git"}, {"github", "desktop"}, {"microsoft", "edge"}, {"notepad-plus-plus", "notepad++"}, {"acme", "python"}, {"python", "python"}}
	items := []inventory.Item{
		{Kind: inventory.KindProgram, Name: "Notepad++ (64-bit x64)", Publisher: "Notepad++ Team"},
		{Kind: inventory.KindProgram, Name: "Git", Publisher: "The Git Development Community"},
		{Kind: inventory.KindProgram, Name: "GitHub Desktop", Publisher: "GitHub, Inc."},
		{Kind: inventory.KindProgram, Name: "Python 3.14.6", Publisher: "Python Software Foundation"},
		{Kind: inventory.KindProgram, Name: "Obscure Tool 2.0", Publisher: "Someone"},
		{Kind: inventory.KindProgram, Name: "Edge Inspector", Publisher: "Someone Else"}, // starts with a product: never a prefix match
	}
	by := map[string]Entry{}
	for _, e := range Draft(items, nil, "2026-10-23", vocab) {
		by[e.WindowsNames[0]] = e
	}
	if n := by["Notepad++ (64-bit x64)"].AdvisoryNames; !reflect.DeepEqual(n, []AdvisoryName{{"notepad-plus-plus", "notepad++"}}) {
		t.Fatalf("notepad++: %v", n)
	}
	if n := by["Git"].AdvisoryNames; !reflect.DeepEqual(n, []AdvisoryName{{"git", "git"}, {"git-scm", "git"}}) { // both vendors share "git"
		t.Fatalf("git: %v", n)
	}
	if n := by["GitHub Desktop"].AdvisoryNames; !reflect.DeepEqual(n, []AdvisoryName{{"github", "desktop"}}) { // exact product, never "git"
		t.Fatalf("github desktop: %v", n)
	}
	if n := by["Python 3.14.6"].AdvisoryNames; !reflect.DeepEqual(n, []AdvisoryName{{"python", "python"}}) { // the vendor sharing "python" wins over acme
		t.Fatalf("python: %v", n)
	}
	if e := by["Obscure Tool 2.0"]; len(e.AdvisoryNames) != 0 || e.Reason != "suggest watch" {
		t.Fatalf("no suggestion: %+v", e)
	}
	if e := by["Edge Inspector"]; len(e.AdvisoryNames) != 0 { // one vendor, so no vendor rule could hide a prefix match
		t.Fatalf("a name that only starts with a product: %+v", e)
	}
	if !strings.HasPrefix(by["Git"].Reason, "suggest watch: 2 advisory name(s)") {
		t.Fatalf("reason: %q", by["Git"].Reason)
	}
}

func TestNormalizeRealNamesFromThisLaptop(t *testing.T) {
	cases := map[string]string{
		"Notepad++ (64-bit x64)":                "notepad++",
		"7-Zip 26.02 (x64)":                     "7-zip",
		"Microsoft .NET Runtime - 8.0.31 (x64)": "microsoft .net runtime",
		"Krita (x64) 5.2.13 (git 6d3651a)":      "krita",
		"Python 3.14.6":                         "python",
		"LM Studio 0.4.24+1":                    "lm studio",
		"Ledger Wallet 2.141.0":                 "ledger wallet",
		"Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.44.35211": "microsoft visual c++ 2015-2022 redistributable",
		"PostgreSQL 18 ": "postgresql 18",
	}
	for in, want := range cases {
		if got := Normalize(in); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestKeySurvivesAnUpdate(t *testing.T) {
	if Key("Notepad++ (64-bit x64)", "Notepad++ Team") != Key("Notepad++ (64-bit x64) ", "Notepad++ Team") ||
		Key("7-Zip 26.02 (x64)", "Igor Pavlov") != Key("7-Zip 26.03 (x64)", "Igor Pavlov") {
		t.Fatal("a version bump must not change the key")
	}
}

func items() []inventory.Item {
	return []inventory.Item{
		{Kind: inventory.KindProgram, Name: "Notepad++ (64-bit x64)", Publisher: "Notepad++ Team"},
		{Kind: inventory.KindProgram, Name: "Windows SDK AddOn", Publisher: "Microsoft Corporation"},
		{Kind: inventory.KindStoreApp, Name: "Claude", Publisher: "Anthropic, PBC"},
		{Kind: inventory.KindStoreApp, Name: "Microsoft.Paint", Publisher: "Microsoft Corporation"},
		{Kind: inventory.KindStoreApp, Name: "Microsoft.VCLibs.140.00", Publisher: "Microsoft Corporation", Extra: map[string]string{"framework": "1"}},
		{Kind: inventory.KindPackage, Name: "httpx"}, // not a program: never needs an entry
		// a package with external content stands in for the desktop program (Question 48)
		{Kind: inventory.KindStoreApp, Name: "NotepadPlusPlus", Publisher: "Notepad++", Version: "1.0.0.0", Extra: map[string]string{"sparse": "1"}},
	}
}

func TestSparsePackagesAreAutoIgnored(t *testing.T) {
	sparse := inventory.Item{Kind: inventory.KindStoreApp, Name: "NotepadPlusPlus", Publisher: "Notepad++", Version: "1.0.0.0", Extra: map[string]string{"sparse": "1"}}
	if !AutoIgnored(sparse) {
		t.Fatal("a package with external content stands in for a desktop program: auto-ignored")
	}
	real := inventory.Item{Kind: inventory.KindStoreApp, Name: "Vendor.App", Publisher: "Vendor", Version: "2.0.0.0", Extra: map[string]string{}}
	if AutoIgnored(real) {
		t.Fatal("a real Store app needs an entry")
	}
	for _, e := range Draft([]inventory.Item{sparse, real}, nil, "2026-10-23", nil) {
		if strings.HasPrefix(e.Key, "notepadplusplus|") {
			t.Fatalf("a sparse package was drafted: %+v", e)
		}
	}
	if c := CoverageOf([]inventory.Item{sparse, real}, nil, nil, time.Now()); c.AutoIgnored != 1 || c.NeedsMapping != 1 {
		t.Fatalf("coverage %+v", c)
	}
}

func TestDraftProposesOnlyNewProgramsWithSuggestions(t *testing.T) {
	existing := []Entry{{Key: Key("Notepad++ (64-bit x64)", "Notepad++ Team"), Status: "watched", Confirmed: "2026-10-20 by the user",
		AdvisoryNames: []AdvisoryName{{"notepad-plus-plus", "notepad++"}}}}
	d := Draft(items(), existing, "2026-10-21", nil)
	if len(d) != 2 {
		t.Fatalf("draft = %+v, want Windows SDK AddOn and Claude only", d)
	}
	for _, e := range d {
		if e.Status != "draft" || e.FirstSeen != "2026-10-21" {
			t.Fatalf("entry %+v", e)
		}
		if strings.HasPrefix(e.Key, "windows sdk addon") && !strings.Contains(e.Reason, "suggest ignore") {
			t.Fatalf("SDK component should be suggested for ignore: %+v", e)
		}
	}
}

func TestCoverageCountsNeedsMappingAndAge(t *testing.T) {
	entries := []Entry{{Key: Key("Notepad++ (64-bit x64)", "Notepad++ Team"), Status: "watched", Confirmed: "x",
		AdvisoryNames: []AdvisoryName{{"notepad-plus-plus", "notepad++"}}}}
	first := map[string]string{Key("Claude", "Anthropic, PBC"): "2026-10-01"}
	c := CoverageOf(items(), entries, first, time.Date(2026, 10, 15, 0, 0, 0, 0, time.UTC))
	// AutoIgnored 3: the Microsoft Store component, the framework and the sparse package (Question 48)
	if c.Watched != 1 || c.NeedsMapping != 2 || c.AutoIgnored != 3 || c.OldestUnmappedDays != 14 {
		t.Fatalf("coverage = %+v", c)
	}
}

func TestLoadValidates(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "translations.json")
	if e, err := Load(p); e != nil || err != nil {
		t.Fatalf("missing file: %v %v", e, err)
	}
	bad := map[string]string{
		"duplicate key":          `[{"key":"a|b","status":"ignored","reason":"r","confirmed":"x"},{"key":"a|b","status":"ignored","reason":"r","confirmed":"x"}]`,
		"bad status":             `[{"key":"a|b","status":"maybe"}]`,
		"watched without names":  `[{"key":"a|b","status":"watched","confirmed":"x"}]`,
		"ignored without reason": `[{"key":"a|b","status":"ignored","confirmed":"x"}]`,
		"unconfirmed watched":    `[{"key":"a|b","status":"watched","keywords":["a"]}]`,
	}
	for name, body := range bad {
		os.WriteFile(p, []byte(body), 0o600)
		if _, err := Load(p); err == nil {
			t.Errorf("%s: Load accepted invalid file", name)
		}
	}
}

// winget_id is the user's own link from a program to the winget package that updates it: the report
// page builds its update command from it (spec §7.7, amended 2026-12-09).
func TestLoadKeepsWingetID(t *testing.T) {
	p := filepath.Join(t.TempDir(), "translations.json")
	os.WriteFile(p, []byte(`[{"key":"acme desktop|acme","status":"watched","keywords":["acme"],"confirmed":"x","winget_id":"Acme.AcmeDesktop"}]`), 0o600)
	e, err := Load(p)
	if err != nil || len(e) != 1 || e[0].WingetID != "Acme.AcmeDesktop" {
		t.Fatalf("got %+v, %v", e, err)
	}
}
