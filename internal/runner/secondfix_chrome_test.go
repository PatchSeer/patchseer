package runner

import (
	"testing"

	"github.com/patchseer/patchseer/internal/findings"
)

// Second review C1: the rule itself, case by case.
func TestBrowserFixReached(t *testing.T) {
	chromium := map[string]string{"program:chrome": "155.0.8059.84", "program:brave": ""}
	rec := func(item, fixed string, inputs ...string) findings.Record {
		return findings.Record{Finding: findings.Finding{Item: item, Fixed: fixed, Inputs: inputs}}
	}
	for _, c := range []struct {
		name string
		r    findings.Record
		want bool
	}{
		{"Chrome at the fix", rec("program:chrome", "155.0.8059.84", "chrome-releases-stable"), true},
		{"Chrome above the fix", rec("program:chrome", "155.0.8059.80", "chrome-releases-stable"), true},
		{"Chrome below the fix", rec("program:chrome", "155.0.8059.90", "chrome-releases-stable"), false},
		{"no fix known", rec("program:chrome", "", "chrome-releases-stable"), false},
		{"Brave with no known Chromium", rec("program:brave", "155.0.8059.84", "brave-latest", "chrome-releases-stable"), false},
		{"browser uninstalled", rec("program:gone", "155.0.8059.90", "chrome-releases-stable"), true},
		{"not from Chrome Releases", rec("program:chrome", "155.0.8059.90", "kev", "kev-records"), true},
	} {
		if got := browserFixReached(chromium, c.r); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
