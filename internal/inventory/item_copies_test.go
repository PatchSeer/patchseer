package inventory

import (
	"context"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"testing"
)

// Each place a package was read keeps its own details: a card builds a command from them, and one
// place's environment or cleaned path says nothing about another's.
func TestEachCopyKeepsItsOwnDetails(t *testing.T) {
	at := func(src string, extra map[string]string) Item {
		return Item{Kind: KindPackage, Name: "pytest", Version: "8.4.2", Source: src, Extra: extra}
	}
	merged := map[string]Item{}
	for _, it := range []Item{
		at(`C:\Py\Lib\site-packages`, map[string]string{"env": "global"}),
		at(`C:\app\.venv\Lib\site-packages`, map[string]string{"env": "venv", "hidden_text_removed": "1"}),
		at(`C:\app\uv.lock`, nil),
		at(`C:\Py\Lib\site-packages`, map[string]string{"env": "venv"}), // a place already read
	} {
		addCopy(merged, "k", it)
	}
	b, err := json.Marshal(merged["k"]) // inventory.json is what the page reads
	if err != nil {
		t.Fatal(err)
	}
	var it Item
	if err := json.Unmarshal(b, &it); err != nil {
		t.Fatal(err)
	}
	if len(it.Copies()) != 3 {
		t.Fatalf("copies %q", it.Copies())
	}
	for src, want := range map[string]map[string]string{
		`C:\Py\Lib\site-packages`:        {"env": "global"},
		`C:\app\.venv\Lib\site-packages`: {"env": "venv", "hidden_text_removed": "1"},
		`C:\app\uv.lock`:                 {},
	} {
		got, known := it.At(src)
		if !known || got.Source != src || !maps.Equal(got.Extra, want) || got.Version != "8.4.2" {
			t.Errorf("%s: known %v, got %+v, want %v", src, known, got, want)
		}
	}
}

// An inventory.json from before places kept their details, or a place the item was not read in:
// nothing is guessed.
func TestACopyWithoutDetailsIsNotKnown(t *testing.T) {
	old := Item{Source: "a", Sources: []string{"a", "b"}, Extra: map[string]string{"env": "global"}}
	if got, known := old.At("a"); !known || got.Extra["env"] != "global" {
		t.Errorf("the first place: %+v %v", got, known)
	}
	for _, src := range []string{"b", "elsewhere"} {
		if got, known := old.At(src); known || got.Source != src || len(got.Extra) != 0 {
			t.Errorf("%s: %+v, known %v", src, got, known)
		}
	}
}

func TestPythonEnvsKeepEachCopysKind(t *testing.T) {
	root := t.TempDir()
	var sites []string
	for _, proj := range []string{"a", "b"} {
		venv := venvDir(t, filepath.Join(root, proj, ".venv"))
		os.WriteFile(filepath.Join(venv, "pyvenv.cfg"), []byte("home = x\n"), 0o600)
		distInfo(t, site(t, venv), "certifi-2026.7.22.dist-info", "uv", false)
		sites = append(sites, site(t, venv))
	}
	res := PythonEnvs{Roots: []string{root}}.Read(context.Background())
	if len(res.Items) != 1 {
		t.Fatalf("%+v", res.Items)
	}
	for _, s := range sites {
		if got, known := res.Items[0].At(s); !known || got.Extra["env"] != "venv" {
			t.Errorf("%s: %+v, known %v", s, got.Extra, known)
		}
	}
}
