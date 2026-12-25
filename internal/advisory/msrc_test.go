package advisory

import (
	"errors"
	"strings"
	"testing"
)

// 3b minor m7: an ADV-style document names no CVE: a sentinel the store treats as an empty
// document, never as a failed fetch. A body that is not CSAF stays a plain failure.
func TestParseMSRCNoCVEIsTheSentinel(t *testing.T) {
	for _, body := range []string{
		`{"document":{"tracking":{"version":"1.0"}},"product_tree":{},"vulnerabilities":[]}`,
		`{"document":{"tracking":{"version":"1.0"}},"product_tree":{},"vulnerabilities":[{"title":"an advisory without a CVE"}]}`,
	} {
		if _, err := ParseMSRC([]byte(body)); !errors.Is(err, ErrNoCVE) {
			t.Errorf("%s: err %v, want ErrNoCVE", body, err)
		}
	}
	if _, err := ParseMSRC([]byte("not json")); err == nil || errors.Is(err, ErrNoCVE) {
		t.Fatalf("not CSAF: err %v, want a plain failure", err)
	}
}

func has(doc MSRCDoc, f WindowsFix) bool {
	for _, w := range doc.Windows {
		if w.Family == f.Family && w.Arch == f.Arch && w.Line == f.Line && w.Build == f.Build && w.Revision == f.Revision {
			return true
		}
	}
	return false
}

func TestParseMSRCCountsWhatItCannotRead(t *testing.T) {
	doc := `{"document":{"tracking":{"version":"1"}},
	 "product_tree":{"branches":[{"category":"product_version_range","name":"<1","product":{"product_id":"1","name":"Windows 12 Version 27H1 for RISC-V Systems <10.0.30000.1"}},
	                             {"category":"product_version_range","name":"<2","product":{"product_id":"2","name":"Windows 11 Version 26H2 for x64-based Systems <10.0.26200.9711"}}]},
	 "vulnerabilities":[{"cve":"CVE-2026-1234","product_status":{"known_affected":["1","2"]},
	   "remediations":[{"category":"vendor_fix","product_ids":["1"],"details":"10.0.30000.1:Security Update:https://support.microsoft.com/help/1"}],
	   "threats":[{"category":"exploit_status","details":"Publicly Disclosed:No;Exploited:No;Latest Software Release:Exploitation Less Likely"}]}]}`
	d, err := ParseMSRC([]byte(doc))
	if err != nil || d.Unparsed != 1 || len(d.Windows) != 0 || d.Exploited {
		t.Fatalf("a name not understood must be counted: %+v err %v", d, err)
	}
	// An affected edition with no fix is understood: there is no fix yet.
	if len(d.NoFix) != 1 || d.NoFix[0] != (WindowsEdition{"windows11", "26H2", "x64"}) {
		t.Fatalf("no fix: %+v", d.NoFix)
	}
	// A fix whose build cannot be read is a fix: never "no fix yet".
	d, err = ParseMSRC([]byte(strings.Replace(strings.Replace(doc, `"product_ids":["1"]`, `"product_ids":["1","2"]`, 1), `"details":"10.0.30000.1:`, `"details":"Release Notes:`, 1)))
	if err != nil || d.Unparsed != 2 || len(d.NoFix) != 0 {
		t.Fatalf("a fix without a readable build: %+v err %v", d, err)
	}
	if _, err := ParseMSRC([]byte(`{"product_tree":{},"vulnerabilities":[]}`)); err == nil {
		t.Fatal("a document without a vulnerability is an error")
	}
}

// Found 2026-10-28 on a real laptop: the four partly read documents behind a standing "windows: not
// fully checked" each named one app whose name starts with "Windows" (Sysinternals Process Monitor,
// the Security App, Defender), never an edition. An edition is "Windows" followed by a version number,
// "Server" or "RT"; anything else is an app with its own version, counted apart and never a gap.
func TestParseMSRCWindowsNamedAppsAreNotEditions(t *testing.T) {
	doc := `{"document":{"tracking":{"version":"1"}},
	 "product_tree":{"branches":[
	   {"product":{"product_id":"1","name":"Windows Sysinternals Process Monitor <v4.04"}},
	   {"product":{"product_id":"2","name":"Windows Security App <1000.27840.1000.0"}},
	   {"product":{"product_id":"3","name":"Windows Defender <1.1.26090.9"}},
	   {"product":{"product_id":"4","name":"Windows Server, version 23H2 (Server Core installation)"}},
	   {"product":{"product_id":"5","name":"Windows RT 8.1"}}]},
	 "vulnerabilities":[{"cve":"CVE-2026-1234","product_status":{"known_affected":["1","2","3","4","5"]},
	   "remediations":[{"category":"vendor_fix","product_ids":["1"],"details":"v4.04:Release Notes"},
	                   {"category":"vendor_fix","product_ids":["2"],"details":"1000.27840.1000.0:Security Update"},
	                   {"category":"vendor_fix","product_ids":["3"],"details":"1.1.26090.9:Security Update"},
	                   {"category":"vendor_fix","product_ids":["4","5"],"details":"Release Notes"}]}]}`
	d, err := ParseMSRC([]byte(doc))
	if err != nil || d.Apps != 3 || d.Unparsed != 2 || len(d.Windows) != 0 {
		t.Fatalf("apps %d (want 3), unparsed editions %d (want 2: a server version and RT), fixes %d, err %v", d.Apps, d.Unparsed, len(d.Windows), err)
	}
}

// MSRC's name for the original Windows 10 release has no "Version": it must not count as unparsed
// (every document listing it would leave the Windows area "not fully checked" for ever).
func TestParseMSRCWindows10WithoutVersion(t *testing.T) {
	doc := `{"document":{"tracking":{"version":"1"}},
	 "product_tree":{"branches":[{"category":"product_version_range","name":"<1","product":{"product_id":"1","name":"Windows 10 for x64-based Systems <10.0.10240.21000"}}]},
	 "vulnerabilities":[{"cve":"CVE-2026-1234","product_status":{"known_affected":["1"]},
	   "remediations":[{"category":"vendor_fix","product_ids":["1"],"details":"10.0.10240.21000:Security Update:https://support.microsoft.com/help/1","url":"https://support.microsoft.com/help/1"}]}]}`
	d, err := ParseMSRC([]byte(doc))
	if err != nil || d.Unparsed != 0 || !has(d, WindowsFix{Family: "windows10", Arch: "x64", Line: "10.0", Build: 10240, Revision: 21000}) {
		t.Fatalf("%+v err %v", d, err)
	}
}
