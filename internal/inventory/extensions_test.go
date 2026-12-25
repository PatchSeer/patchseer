package inventory

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVSCodeExtensions(t *testing.T) {
	home := t.TempDir()
	d := filepath.Join(home, ".vscode", "extensions")
	os.MkdirAll(d, 0o700)
	os.WriteFile(filepath.Join(d, "extensions.json"), fixture(t, filepath.Join("vscode", "extensions.json")), 0o600)
	r := VSCode{Home: home}.Read(context.Background())
	if r.Err != "" || r.Count != 1 || r.Items[0].ID != "golang.go" || r.Items[0].Version != "0.47.1" || r.Units != 1 {
		t.Fatalf("got %+v", r)
	}
}

func TestSecurePreferences(t *testing.T) {
	readFile := func(p string) ([]byte, error) {
		if strings.HasSuffix(p, filepath.Join("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", "2.0.0_0", "manifest.json")) {
			return []byte(`{"name":"From Disk","version":"2.0.0"}`), nil
		}
		return nil, errors.New("not found")
	}
	items, n, skipped, err := parseSecurePreferences(fixture(t, filepath.Join("browser", "SecurePreferences.json")), `C:\X\Extensions`, readFile)
	if err != nil {
		t.Fatal(err)
	}
	if n != 4 || skipped["partial entry"] != 1 || skipped["browser component"] != 1 || skipped["malformed id"] != 1 {
		t.Fatalf("n=%d skipped=%v", n, skipped)
	}
	m := map[string]Item{}
	for _, it := range items {
		m[it.ID] = it
	}
	if len(m) != 3 {
		t.Fatalf("items = %+v", items)
	}
	if m["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"].Extra["store"] != "chrome_web_store" {
		t.Fatalf("a = %+v", m["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"])
	}
	if m["cccccccccccccccccccccccccccccccc"].Extra["store"] != "unpacked" {
		t.Fatalf("c = %+v", m["cccccccccccccccccccccccccccccccc"])
	}
	e := m["eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"]
	if e.Name != "From Disk" || e.Extra["disabled"] != "1" || e.Extra["store"] != "chrome_web_store" {
		t.Fatalf("e = %+v (manifest must be read from disk; disabled flagged)", e)
	}
}

func TestTruncatedSecurePreferencesIsAnErrorNotZero(t *testing.T) {
	_, _, _, err := parseSecurePreferences([]byte(`{"extensions":{"settings":{"aaa`), `C:\X`, os.ReadFile)
	if err == nil {
		t.Fatal("a half-written Secure Preferences must be a reader failure")
	}
}

// Milestone 3d (deviation 11): each channel is its own install with its own user-data folder.
func TestBrowserReadersCoverTheChannels(t *testing.T) {
	local := `C:\L`
	want := map[string][2]string{ // reader -> folder under LOCALAPPDATA, channel
		"chrome":        {`Google\Chrome\User Data`, "stable"},
		"chrome_beta":   {`Google\Chrome Beta\User Data`, "beta"},
		"chrome_dev":    {`Google\Chrome Dev\User Data`, "dev"},
		"chrome_canary": {`Google\Chrome SxS\User Data`, "canary"},
		"brave":         {`BraveSoftware\Brave-Browser\User Data`, "stable"},
		"brave_beta":    {`BraveSoftware\Brave-Browser-Beta\User Data`, "beta"},
		"brave_nightly": {`BraveSoftware\Brave-Browser-Nightly\User Data`, "nightly"},
		"edge":          {`Microsoft\Edge\User Data`, "stable"},
		"edge_beta":     {`Microsoft\Edge Beta\User Data`, "beta"},
		"edge_dev":      {`Microsoft\Edge Dev\User Data`, "dev"},
		"edge_canary":   {`Microsoft\Edge SxS\User Data`, "canary"},
	}
	readers := BrowserReaders(local)
	if len(readers) != len(want) {
		t.Fatalf("%d readers, want %d", len(readers), len(want))
	}
	for _, r := range readers {
		b, ok := r.(Browser)
		w, known := want[r.Name()]
		if !ok || !known || b.UserDataDir != filepath.Join(local, w[0]) || b.Channel != w[1] {
			t.Errorf("%s: %+v, want %v", r.Name(), r, w)
		}
	}
}

func TestBrowserChannelItemsCarryTheChannel(t *testing.T) {
	ud := t.TempDir()
	os.MkdirAll(filepath.Join(ud, "Default"), 0o700)
	os.WriteFile(filepath.Join(ud, "Default", "Secure Preferences"), fixture(t, filepath.Join("browser", "SecurePreferences.json")), 0o600)
	r := Browser{ReaderName: "chrome_beta", UserDataDir: ud, Channel: "beta"}.Read(context.Background())
	if r.Err != "" || len(r.Items) == 0 {
		t.Fatalf("%+v", r)
	}
	for _, it := range r.Items {
		// the runner sends only stable Chrome's IDs to the update-check: a beta item must say so
		if it.Extra["channel"] != "beta" || it.Extra["browser"] != "chrome_beta" {
			t.Fatalf("%+v", it)
		}
	}
}

func TestBrowserProfileDiscovery(t *testing.T) {
	ud := t.TempDir()
	for _, prof := range []string{"Default", "Profile 1", "System Profile"} {
		os.MkdirAll(filepath.Join(ud, prof), 0o700)
		os.WriteFile(filepath.Join(ud, prof, "Secure Preferences"), fixture(t, filepath.Join("browser", "SecurePreferences.json")), 0o600)
	}
	r := Browser{ReaderName: "chrome", UserDataDir: ud}.Read(context.Background())
	if r.Err != "" || r.Count != 8 || r.Units != 2 { // Default + Profile 1 only; 4 parsed entries each (malformed and partial excluded)
		t.Fatalf("got Count=%d Units=%d Err=%q", r.Count, r.Units, r.Err)
	}
	if r := (Browser{ReaderName: "edge", UserDataDir: filepath.Join(ud, "nope")}).Read(context.Background()); r.Present {
		t.Fatal("a browser that is not installed is not_present")
	}
}
