package advisory

import "testing"

func TestParseKEVRules(t *testing.T) {
	es, bad, err := ParseKEV([]byte(`{"vulnerabilities":[
		{"cveID":"CVE-2026-1","vendorProject":"V","product":"P","dateAdded":"2026-10-01","knownRansomwareCampaignUse":"Known"},
		{"cveID":"CVE-26-1","vendorProject":"V","product":"P"}]}`))
	if err != nil || bad != 2 || len(es) != 0 {
		t.Fatalf("CVE-2026-1 has a 1-digit number and CVE-26-1 a 2-digit year: both bad; got %+v bad %d err %v", es, bad, err)
	}
	es, _, _ = ParseKEV([]byte(`{"vulnerabilities":[{"cveID":"CVE-2026-1234","vendorProject":"V","product":"P","knownRansomwareCampaignUse":"Known"}]}`))
	if len(es) != 1 || !es[0].Ransomware {
		t.Fatalf("%+v", es)
	}
	if _, _, err := ParseKEV([]byte(`{"vulnerabilities":`)); err == nil {
		t.Fatal("a truncated body must be an error")
	}
}
