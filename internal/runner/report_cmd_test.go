package runner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/state"
)

// writeAcmeState leaves a current finding on a program whose winget_id is in the user's
// translations.json, and the winget package in the inventory: the run's page must show its command.
func writeAcmeState(t *testing.T, stateDir, configDir string) {
	t.Helper()
	os.MkdirAll(stateDir, 0o700)
	os.MkdirAll(configDir, 0o700)
	now := "2026-11-05T08:00:00Z"
	state.WriteJSON(filepath.Join(stateDir, "findings.json"), map[string]any{
		"CVE-2026-9|acme": map[string]any{
			"advisory": "CVE-2026-9", "item": "program:acme tool|acme", "tier": 2, "reason": "affected",
			"product": "Acme Tool", "installed": "1.0", "what": "A flaw", "fixed": "1.1",
			"first_seen": now, "last_seen": now, "waiting_since": "2026-10-20T08:00:00Z",
		},
	})
	state.WriteJSON(filepath.Join(stateDir, "delivery.json"), map[string]any{"last_matched": now})
	state.WriteJSON(filepath.Join(stateDir, "inventory.json"), []inventory.Item{{Kind: inventory.KindWingetPackage, Name: "Acme.Tool", ID: "Acme.Tool", Extra: map[string]string{"source": "winget"}}})
	os.WriteFile(filepath.Join(configDir, "translations.json"),
		[]byte(`[{"key":"acme tool|acme","status":"watched","keywords":["acme"],"confirmed":"x","winget_id":"Acme.Tool","update_url":"https://acme.example/get"}]`), 0o600)
}

func TestRunPageUsesTheUsersWingetIDs(t *testing.T) {
	p := setup(t)
	writeAcmeState(t, p.State, p.Config)
	st := Status{Outcome: "ok", StartedAt: "2026-11-05T07:59:00Z", FinishedAt: "2026-11-05T08:00:00Z"}
	if err := writeReport(p, st, time.UTC, RunRecord{}); err != nil {
		t.Fatal(err)
	}
	html, err := os.ReadFile(filepath.Join(p.Digest, "report.html"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(html), `<code class="cmd">winget upgrade --id Acme.Tool --exact --source winget</code>`) {
		t.Error("the run's page shows no winget command for a program the user mapped")
	}
	if !strings.Contains(string(html), `href="https://acme.example/get"`) {
		t.Error("the run's page shows no download link for a command that has waited since October 20")
	}
}

// The run's page names the next slot after the run ended, in the run's own zone.
func TestRunPageNamesTheNextScan(t *testing.T) {
	p := setup(t)
	writeAcmeState(t, p.State, p.Config)
	st := Status{Outcome: "ok", LaunchedBy: "schedule", StartedAt: "2026-11-05T07:59:00Z", FinishedAt: "2026-11-05T08:00:00Z"}
	if err := writeReport(p, st, time.UTC, RunRecord{}); err != nil {
		t.Fatal(err)
	}
	html, err := os.ReadFile(filepath.Join(p.Digest, "report.html"))
	if err != nil || !strings.Contains(string(html), "after the next scan, at 13:00 (or when") {
		t.Errorf("err %v: the page does not name the 13:00 scan", err)
	}
}

// A practice run's page shows no command that would act on the real state (the set-aside plan).
func TestRunPageKnowsPractice(t *testing.T) {
	p := setup(t)
	writeAcmeState(t, p.State, p.Config)
	st := Status{Outcome: "ok", StartedAt: "2026-11-05T07:59:00Z", FinishedAt: "2026-11-05T08:00:00Z"}
	for _, practice := range []bool{false, true} {
		p.Practice = practice
		if err := writeReport(p, st, time.UTC, RunRecord{}); err != nil {
			t.Fatal(err)
		}
		html, err := os.ReadFile(filepath.Join(p.Digest, "report.html"))
		if err != nil || strings.Contains(string(html), "Checked it? Set it aside") == practice {
			t.Errorf("practice %v, err %v: wrong set-aside command", practice, err)
		}
	}
}
