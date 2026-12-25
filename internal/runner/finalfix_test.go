package runner

import (
	"strings"
	"testing"
)

// Final review I1: an input that parses but holds nothing usable (a Chrome feed of only mobile
// posts, an empty list) is a page that changed shape, never "nothing to match": unavailable, so
// nothing it fed resolves.
func TestInputWithNothingUsableIsUnavailable(t *testing.T) {
	empty := map[string]string{
		"kev":                    `{"vulnerabilities":[{"cveID":"not a CVE"}]}`,
		"chrome-releases-stable": `<feed><entry><title>Chrome for Android Update</title></entry></feed>`,
		"edge-relnotes-security": "<h2>Notes</h2><p>nothing here</p>", // 3b second review M7
		"brave-latest":           `<h2>Desktop</h2><p>no release here</p>`,
		"vsmarketplace-removed":  "| Extension Identifier | Removal Date | Type |\n|---|---|---|\n",
		"chrome-mal-ids":         "EXTID\n",
		"malext-sentry":          "extension_id\n",
	}
	for id, body := range empty {
		in := matchInputsParsed{avail: map[string]bool{}, lists: map[string]map[string]bool{}}
		if parseInput(id, []byte(body), &in) {
			t.Errorf("%s: nothing usable counted as available", id)
		}
		if _, kept := in.lists[id]; kept {
			t.Errorf("%s: an unavailable list kept", id)
		}
	}
	in := matchInputsParsed{avail: map[string]bool{}, lists: map[string]map[string]bool{}}
	if !parseInput("chrome-mal-ids", []byte("EXTID\n"+strings.Repeat("a", 32)+"\n"), &in) {
		t.Fatal("a list with one ID must be available") // the control: the check is not "always false"
	}
}
