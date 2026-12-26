package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/patchseer/patchseer/internal/lock"
	"github.com/patchseer/patchseer/internal/state"
)

// Every run ends at a mistake in settings.json, so without this the page of the last good scan would say
// "All clear" for ever (R2, 2026-12-25). The test holds the run lock, so a broken check ends "skipped"
// instead of scanning this machine.
func TestSettingsMistakeReachesThePage(t *testing.T) {
	isolatedRun(t)
	root := programRoot(t)
	stateDir := filepath.Join(root, "state")
	writeScan(t, stateDir, "Real Example")
	state.WriteJSON(filepath.Join(stateDir, "findings.json"), map[string]any{})
	lk, err := lock.Acquire(filepath.Join(stateDir, "run.lock"), "held by the test")
	if err != nil {
		t.Fatal(err)
	}
	defer lk.Release()
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	custom := filepath.Join(t.TempDir(), "digest")
	name, _ := json.Marshal(custom)
	var out, errb bytes.Buffer
	if code := cmdReport(nil, &out, &errb, nil); code != 0 {
		t.Fatalf("exit %d %s", code, errb.String())
	}
	def := filepath.Join(home, "security-digest", "report.html")
	if b, _ := os.ReadFile(def); strings.Contains(string(b), "Scans have stopped") || !strings.Contains(string(b), "Last scan: ") {
		t.Fatal("the clean page is not there to start from")
	}
	os.MkdirAll(filepath.Join(root, "config"), 0o700)
	for _, c := range []struct{ body, page, text string }{
		{`{"schema": "patchseer-settings@2",`, def, "There is a mistake in settings.json: it is not valid JSON."},
		{`{"schema": "patchseer-settings@2", "digest_folder": "PLANTED\\relative"}`, def, "settings.json: digest_folder: not an absolute path."},
		{`{"schema": "patchseer-settings@2", "digest_folder": ` + string(name) + `, "always_fetch": ["planted-source"]}`, filepath.Join(custom, "report.html"),
			"settings.json: always_fetch names an unknown source."},
	} {
		os.Remove(c.page)
		os.WriteFile(filepath.Join(root, "config", "settings.json"), []byte(c.body), 0o600)
		out.Reset()
		errb.Reset()
		if code := realMain([]string{"run"}, &out, &errb); code != 3 {
			t.Fatalf("%s: exit %d", c.text, code)
		}
		b, err := os.ReadFile(c.page)
		page := string(b)
		if err != nil || !strings.Contains(page, "<h1>Scans have stopped</h1>") || !strings.Contains(page, c.text) {
			t.Errorf("%s: not on the page (err %v)", c.text, err)
		}
		if strings.Contains(page, "All clear") || strings.Contains(strings.ToLower(page), "planted") || strings.Contains(errb.String(), "not written") {
			t.Errorf("%s: the page still reads clear, or names the value; stderr %q", c.text, errb.String())
		}
	}
}
