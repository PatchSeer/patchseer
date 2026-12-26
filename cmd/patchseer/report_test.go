package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/patchseer/patchseer/internal/report"
	"github.com/patchseer/patchseer/internal/state"
)

func reportDirs(t *testing.T) (home, local string) {
	t.Helper()
	home, local = t.TempDir(), t.TempDir()
	// Windows takes the home folder from USERPROFILE; other systems from HOME.
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("LOCALAPPDATA", local)
	return home, local
}

func writeScan(t *testing.T, stateDir, product string) {
	t.Helper()
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	state.WriteJSON(filepath.Join(stateDir, "status.json"), map[string]any{
		"outcome": "ok", "launched_by": "hand",
		"started_at": "2026-10-21T11:00:00Z", "finished_at": "2026-10-21T12:00:00Z",
	})
	state.WriteJSON(filepath.Join(stateDir, "findings.json"), map[string]any{
		"CVE-2026-1|x": map[string]any{
			"advisory": "CVE-2026-1", "item": "x", "tier": 2, "reason": "affected",
			"product": product, "installed": "1.0", "what": "A sample flaw",
			"do": "Update " + product + " to 1.1 or later", "fixed": "1.1",
			"first_seen": "2026-10-21T12:00:00Z", "last_seen": "2026-10-21T12:00:00Z",
		},
	})
	state.WriteJSON(filepath.Join(stateDir, "delivery.json"), map[string]any{"last_matched": "2026-10-21T12:00:00Z"})
}

func TestReportCommandWritesThePageAndPrintsOnlyThePath(t *testing.T) {
	home, _ := reportDirs(t)
	stateDir := filepath.Join(programRoot(t), "state")
	writeScan(t, stateDir, "Real Example")
	var out, errb bytes.Buffer
	if code := cmdReport(nil, &out, &errb, nil); code != 0 {
		t.Fatalf("exit %d stderr %q", code, errb.String())
	}
	path := filepath.Join(home, "security-digest", "report.html")
	if strings.TrimSpace(out.String()) != "report: "+path {
		t.Fatalf("stdout %q", out.String())
	}
	if strings.Contains(out.String(), "Real Example") || strings.Contains(out.String(), "CVE-2026") {
		t.Fatalf("the command printed a finding: %q", out.String())
	}
	b, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(b), "Real Example") || strings.Count(string(b), "<script") != 1 {
		t.Fatalf("page err %v:\n%s", err, b)
	}
	if _, err := os.Stat(filepath.Join(programRoot(t), "practice", "digest", "report.html")); err == nil {
		t.Fatal("the real report was also written into the practice folder")
	}
}

func TestReportPracticeDoesNotTouchTheRealDigest(t *testing.T) {
	home, _ := reportDirs(t)
	writeScan(t, filepath.Join(programRoot(t), "practice", "state"), "Practice Example")
	var out, errb bytes.Buffer
	if code := cmdReport([]string{"--practice"}, &out, &errb, nil); code != 0 {
		t.Fatalf("exit %d stderr %q stdout %q", code, errb.String(), out.String())
	}
	prac := filepath.Join(programRoot(t), "practice", "digest", "report.html")
	b, err := os.ReadFile(prac)
	if err != nil || !strings.Contains(string(b), "Practice Example") {
		t.Fatalf("practice page err %v:\n%s", err, b)
	}
	if _, err := os.Stat(filepath.Join(home, "security-digest", "report.html")); err == nil {
		t.Fatal("practice wrote the real digest")
	}
}

func TestReportNoScanExits3(t *testing.T) {
	reportDirs(t)
	var out, errb bytes.Buffer
	opened := false
	code := cmdReport([]string{"--open"}, &out, &errb, func(string) error { opened = true; return nil })
	if code != 3 || !strings.Contains(errb.String(), "no scan recorded") || !opened {
		t.Fatalf("exit %d stderr %q opened %v", code, errb.String(), opened)
	}
	if !strings.Contains(out.String(), "report.html") {
		t.Fatalf("stdout %q", out.String())
	}
	path := strings.TrimPrefix(strings.TrimSpace(out.String()), "report: ")
	b, _ := os.ReadFile(path)
	if !strings.Contains(string(b), "No scan recorded") || strings.Contains(string(b), "All clear") {
		t.Fatalf("page:\n%s", b)
	}
}

func TestReportOpenFailureDoesNotPrintTheCause(t *testing.T) {
	home, _ := reportDirs(t)
	writeScan(t, filepath.Join(programRoot(t), "state"), "Real Example")
	var out, errb bytes.Buffer
	code := cmdReport([]string{"--open"}, &out, &errb, func(string) error { return errors.New("PLANTED-open-error") })
	if code != 3 || strings.TrimSpace(errb.String()) != "could not open the report" {
		t.Fatalf("exit %d stderr %q", code, errb.String())
	}
	if !strings.Contains(out.String(), filepath.Join(home, "security-digest", "report.html")) {
		t.Fatalf("stdout %q", out.String())
	}
}

func TestReportUsageNamesTheCommand(t *testing.T) {
	var out, errb bytes.Buffer
	realMain(nil, &out, &errb)
	if !strings.Contains(errb.String(), "patchseer report [--open] [--practice]") {
		t.Fatalf("usage = %q", errb.String())
	}
}

// The report command reads the user's translations.json for winget IDs (spec §7.7, amended
// 2026-12-09): without it no program card could show a winget command.
func TestReportCommandUsesTheUsersWingetIDs(t *testing.T) {
	home, _ := reportDirs(t)
	stateDir := filepath.Join(programRoot(t), "state")
	configDir := filepath.Join(programRoot(t), "config")
	writeScan(t, stateDir, "Acme Tool")
	os.MkdirAll(configDir, 0o700)
	state.WriteJSON(filepath.Join(stateDir, "findings.json"), map[string]any{
		"CVE-2026-1|x": map[string]any{
			"advisory": "CVE-2026-1", "item": "program:acme tool|acme", "tier": 2, "reason": "affected",
			"product": "Acme Tool", "installed": "1.0", "what": "A sample flaw", "fixed": "1.1",
			"first_seen": "2026-10-21T12:00:00Z", "last_seen": "2026-10-21T12:00:00Z", "waiting_since": "2026-10-01T12:00:00Z",
		},
	})
	state.WriteJSON(filepath.Join(stateDir, "inventory.json"), []map[string]any{{"kind": "winget_package", "name": "Acme.Tool", "id": "Acme.Tool", "extra": map[string]string{"source": "winget"}}})
	os.WriteFile(filepath.Join(configDir, "translations.json"),
		[]byte(`[{"key":"acme tool|acme","status":"watched","keywords":["acme"],"confirmed":"x","winget_id":"Acme.Tool","update_url":"https://acme.example/get"}]`), 0o600)
	var out, errb bytes.Buffer
	if code := cmdReport(nil, &out, &errb, nil); code != 0 {
		t.Fatalf("exit %d stderr %q", code, errb.String())
	}
	b, err := os.ReadFile(filepath.Join(home, "security-digest", "report.html"))
	if err != nil || !strings.Contains(string(b), `<code class="cmd">winget upgrade --id Acme.Tool --exact --source winget</code>`) {
		t.Fatalf("no winget command on the page (err %v)", err)
	}
	if !strings.Contains(string(b), `href="https://acme.example/get"`) {
		t.Fatal("no download link on the page for a command that has waited since October 1")
	}
}

func TestReportCommandNamesTheNextScan(t *testing.T) {
	home, _ := reportDirs(t)
	stateDir := filepath.Join(programRoot(t), "state")
	writeScan(t, stateDir, "Real Example")
	state.WriteJSON(filepath.Join(stateDir, "runs.json"), []map[string]any{{"outcome": "ok", "launched_by": "schedule"}})
	var out, errb bytes.Buffer
	if code := cmdReport(nil, &out, &errb, nil); code != 0 {
		t.Fatalf("exit %d stderr %q", code, errb.String())
	}
	b, err := os.ReadFile(filepath.Join(home, "security-digest", "report.html"))
	if err != nil || !strings.Contains(string(b), "after the next scan, at ") || !strings.Contains(string(b), report.RunNowCommand) {
		t.Fatalf("err %v: the page names no next scan", err)
	}
}
