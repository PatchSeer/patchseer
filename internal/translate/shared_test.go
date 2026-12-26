package translate

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/patchseer/patchseer/internal/inventory"
)

func TestSharedListIsValid(t *testing.T) {
	es, err := Shared()
	if err != nil {
		t.Fatal(err)
	}
	if len(es) == 0 {
		t.Fatal("the shared list is empty: nothing would be checked on a new PC")
	}
	for _, k := range []string{"7-zip|igor pavlov", "vlc media player|videolan", "mozilla firefox|mozilla"} {
		if !slices.ContainsFunc(es, func(e Entry) bool { return e.Key == k && e.Status == "watched" }) {
			t.Errorf("no watched entry %q", k)
		}
	}
}

func TestSharedListRefusesWhatItMustNotHold(t *testing.T) {
	const ok = `{"key":"a|b","status":"watched","advisory_names":[{"vendor":"B","product":"A"}]}`
	if es, err := parseShared([]byte("[" + ok + "]")); err != nil || len(es) != 1 {
		t.Fatalf("the control: %v %v", es, err)
	}
	for name, body := range map[string]string{
		"empty":              `[]`,
		"not JSON":           `[`,
		"unknown field":      `[{"key":"a|b","status":"ignored","note":"x"}]`,
		"duplicate key":      "[" + ok + "," + ok + "]",
		"no publisher part":  `[{"key":"a","status":"ignored"}]`,
		"key not normalised": `[{"key":"A 1.2|b","status":"ignored"}]`,
		"watched, no names":  `[{"key":"a|b","status":"watched","keywords":["a"]}]`,
		"an empty name":      `[{"key":"a|b","status":"watched","advisory_names":[{"vendor":"B","product":""}]}]`,
		"draft":              `[{"key":"a|b","status":"draft"}]`,
		"who confirmed it":   `[{"key":"a|b","status":"ignored","confirmed":"2026-10-14"}]`,
		"a fix in words":     `[{"key":"a|b","status":"watched","advisory_names":[{"vendor":"B","product":"A"}],"known_fixes":[{"cve":"CVE-2025-0411","fixed":"new"}]}]`,
		"a fix for no CVE":   `[{"key":"a|b","status":"watched","advisory_names":[{"vendor":"B","product":"A"}],"known_fixes":[{"cve":"CVE-2025-1","fixed":"1.2"}]}]`,
		"when it was seen":   `[{"key":"a|b","status":"ignored","first_seen":"2026-10-14"}]`,
		"a reason":           `[{"key":"a|b","status":"ignored","reason":"mine"}]`,
		"a page without TLS": `[{"key":"a|b","status":"watched","advisory_names":[{"vendor":"B","product":"A"}],"winget_id":"B.A","update_url":"http://a.example/"}]`,
	} {
		if _, err := parseShared([]byte(body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestOwnEntryWins(t *testing.T) {
	shared := []Entry{{Key: "a|p", Status: "watched", WingetID: "shared", KnownFixes: []KnownFix{{"CVE-2025-0411", "24.09"}}}, {Key: "b|p", Status: "watched"}, {Key: "c|p", Status: "watched", WingetID: "c"}}
	own := []Entry{{Key: "a|p", Status: "ignored"}, {Key: "c|p", Status: "draft"}, {Key: "d|p", Status: "draft"}}
	got := merge(own, shared)
	by := map[string]Entry{}
	for _, e := range got {
		if _, twice := by[e.Key]; twice {
			t.Errorf("%s is there twice", e.Key)
		}
		by[e.Key] = e
	}
	if len(got) != 4 || by["a|p"].Status != "ignored" || by["a|p"].WingetID != "" || len(by["a|p"].KnownFixes) != 1 || by["b|p"].Status != "watched" || by["d|p"].Status != "draft" {
		t.Errorf("merged = %+v", got)
	}
	if by["c|p"].Status != "watched" || by["c|p"].WingetID != "c" { // a draft was never confirmed: it hides nothing
		t.Errorf("a draft hides the shared entry: %+v", by["c|p"])
	}
}

func TestLoadMergedKeepsSharedWhenTheOwnListIsBroken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "translations.json")
	shared, _ := Shared()
	if es, err := LoadMerged(path); err != nil || len(es) != len(shared) {
		t.Errorf("no own list: %d entries, err %v", len(es), err)
	}
	os.WriteFile(path, []byte(`[{"key":"x|p","status":"watched"}]`), 0o600)
	es, err := LoadMerged(path)
	if err == nil || !strings.Contains(err.Error(), "translations.json") || len(es) != len(shared) {
		t.Errorf("a broken own list: %d entries, err %v", len(es), err)
	}
	os.WriteFile(path, []byte(`[{"key":"x|p","status":"ignored","reason":"r","confirmed":"c"}]`), 0o600)
	if es, err := LoadMerged(path); err != nil || len(es) != len(shared)+1 {
		t.Errorf("a good own list: %d entries, err %v", len(es), err)
	}
}

// As a clean Windows 11 lists them (Windows Sandbox, 2026-12-25): WebView2 has no publisher there.
func TestSharedListOnACleanWindows(t *testing.T) {
	entries, err := LoadMerged(filepath.Join(t.TempDir(), "none.json"))
	if err != nil {
		t.Fatal(err)
	}
	items := []inventory.Item{{Kind: inventory.KindProgram, Name: "Microsoft Edge", Publisher: "Microsoft Corporation"},
		{Kind: inventory.KindProgram, Name: "Microsoft Edge WebView2 Runtime"}}
	if got := Unchecked(items, entries); len(got) != 0 {
		t.Errorf("not checked: %v", got)
	}
}
