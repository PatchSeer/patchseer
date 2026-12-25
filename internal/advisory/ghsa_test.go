package advisory

import "testing"

func TestParseGHSARules(t *testing.T) {
	if _, _, err := ParseGHSA([]byte(`{"message":"API rate limit exceeded"}`)); err == nil {
		t.Fatal("an object is an error, never an empty list")
	}
	if _, _, err := ParseGHSA([]byte(`[{"ghsa_id":`)); err == nil {
		t.Fatal("a truncated body is an error")
	}
	list, bad, err := ParseGHSA([]byte(`[]`))
	if err != nil || bad != 0 || len(list) != 0 {
		t.Fatalf("an empty list is sound: %v %d %v", list, bad, err)
	}
	rlo := string(rune(0x202E))
	list, bad, err = ParseGHSA([]byte(`[
		{"ghsa_id":"GHSA-xxxx","cve_id":"CVE-2026-1234","vulnerabilities":[]},
		{"ghsa_id":"GHSA-aaaa-bbbb-cccc","cve_id":"CVE-1-1","withdrawn_at":"2026-01-01T00:00:00Z","html_url":"http://github.com/x","published_at":"soon",
		 "summary":"Note` + rlo + `pad","vulnerabilities":[{"package":{"ecosystem":"NPM","name":"p"},"vulnerable_version_range":"< 1","patched_versions":"1"}]}]`))
	if err != nil || bad != 1 || len(list) != 1 {
		t.Fatalf("%+v bad %d err %v", list, bad, err)
	}
	a := list[0]
	if a.CVE != "" || !a.Withdrawn || a.URL != "" || a.Published != "" || a.Summary != "Notepad" || !a.Hidden ||
		a.Vulns[0] != (GHSAVuln{"npm", "p", "< 1", "1"}) {
		t.Fatalf("%+v", a)
	}
}
