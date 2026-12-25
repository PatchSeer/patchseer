package advisory

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// msList wraps rows as the Update Guide API sends them.
func msList(rows ...string) []byte {
	return []byte(fmt.Sprintf(`{"@odata.context":"c","@odata.count":%d,"value":[%s]}`, len(rows), strings.Join(rows, ",")))
}

const winRow = `{"cveNumber":"ADV260003","product":"Windows 11 Version 26H2 for x64-based Systems","impact":"Spoofing","kbArticles":[]}`

func TestWindowsProduct(t *testing.T) {
	for name, want := range map[string]struct {
		e WindowsEdition
		k ProductKind
	}{
		"Windows 11 Version 26H2 for x64-based Systems":                {WindowsEdition{"windows11", "26H2", "x64"}, KnownWindows},
		"Windows 11 version 26h1 for ARM64-based Systems":              {WindowsEdition{"windows11", "26H1", "arm64"}, KnownWindows},
		"Windows 11 Version 25H2 for x64-based Systems <10.0.26200.10": {WindowsEdition{"windows11", "25H2", "x64"}, KnownWindows},
		"Windows 10 for 32-bit Systems":                                {WindowsEdition{"windows10", "", "x86"}, KnownWindows},
		"Windows Server 2025 (Server Core installation)":               {WindowsEdition{"server", "2025", ""}, KnownWindows},
		"Windows Server 2012 R2":                                       {WindowsEdition{"server", "2012 R2", ""}, KnownWindows},
		"Windows Server 2022, 23H2 Edition (Server Core installation)": {WindowsEdition{"server", "", ""}, KnownWindows},
		"Microsoft Windows 11 Version 26H2 for x64-based Systems":      {WindowsEdition{"windows11", "26H2", "x64"}, KnownWindows},
		"Windows 8.1 for x64-based systems":                            {WindowsEdition{}, OlderWindows},
		"Windows 7 for 32-bit Systems Service Pack 1":                  {WindowsEdition{}, OlderWindows},
		"Windows RT 8.1":                                          {WindowsEdition{}, OlderWindows},
		"Windows 11, 27H1 edition (x64)":                          {WindowsEdition{}, UnreadWindows},
		"Windows 12 Version 27H1 for x64-based Systems":           {WindowsEdition{}, UnreadWindows},
		"Windows Server, version 23H2 (Server Core installation)": {WindowsEdition{}, UnreadWindows},
		"Windows Defender <1.1.26090.9":                           {WindowsEdition{}, NotWindows},
		"Microsoft Office LTSC 2024 for 64-bit editions":          {WindowsEdition{}, NotWindows},
	} {
		if e, k := WindowsProduct(name); e != want.e || k != want.k {
			t.Errorf("%q: %+v kind %d, want %+v kind %d", name, e, k, want.e, want.k)
		}
	}
}

func TestParseMSProducts(t *testing.T) {
	got, named, err := ParseMSProducts(msList(winRow,
		`{"cveNumber":"ADV230002","product":"Windows 10 Version 22H2 for ARM64-based Systems","impact":" Security Feature Bypass ","kbArticles":[{"fixedBuildNumber":"10.0.19045.3208"},{"fixedBuildNumber":"V1.003"}]}`,
		`{"cveNumber":"ADV230002","product":"Windows Server 2022","impact":null,"kbArticles":[{"fixedBuildNumber":null}]}`,
		`{"cveNumber":"ADV270001","product":"Windows 11, 27H1 edition (x64)","impact":"Spoofing","kbArticles":[]}`,
		`{"cveNumber":"ADV270001","product":"Windows 8.1 for x64-based systems","impact":"Spoofing","kbArticles":[]}`,
		`{"cveNumber":"ADV260002","product":"Microsoft Exchange Online","impact":null,"kbArticles":[]}`))
	if err != nil || len(got) != 4 {
		t.Fatalf("%d products, want 4 (older Windows and other products left out), err %v", len(got), err)
	}
	if !named["ADV260002"] || len(named) != 4 {
		t.Errorf("advisories that name a product: %v", named)
	}
	if p := got[0]; p.Advisory != "ADV260003" || p.Edition != (WindowsEdition{"windows11", "26H2", "x64"}) || p.Impact != "Spoofing" || len(p.Builds) != 0 || p.OtherFix || p.Unread {
		t.Errorf("no fix: %+v", p)
	}
	if p := got[1]; p.Impact != "Security Feature Bypass" || !slices.Equal(p.Builds, []WindowsBuild{{19045, 3208}}) || !p.OtherFix {
		t.Errorf("a fix with a build and one without: %+v", p)
	}
	if p := got[2]; p.Impact != "" || len(p.Builds) != 0 || !p.OtherFix {
		t.Errorf("a fix without a readable build is still a fix: %+v", p)
	}
	if p := got[3]; !p.Unread || p.Edition != (WindowsEdition{}) {
		t.Errorf("a Windows name not understood: %+v", p)
	}
}

// A list that changed shape is an error, never "nothing affects you" (hard rule 7).
func TestParseMSProductsRefusesAChangedList(t *testing.T) {
	for what, body := range map[string][]byte{
		"not JSON":              []byte("<html>"),
		"no list":               []byte(`{"@odata.count":0}`),
		"empty":                 msList(),
		"a second page":         []byte(`{"@odata.nextLink":"https://api.msrc.microsoft.com/x","value":[` + winRow + `]}`),
		"a count that is off":   []byte(`{"@odata.count":2,"value":[` + winRow + `]}`),
		"no Windows 10 or 11":   msList(strings.Replace(winRow, "Windows 11 Version", "Win11", 1)),
		"only a server":         msList(`{"cveNumber":"ADV260003","product":"Windows Server 2025","impact":"Spoofing","kbArticles":[]}`),
		"a row with no impact":  msList(winRow, strings.Replace(winRow, `"impact"`, `"impactName"`, 1)),
		"a row with no product": msList(winRow, strings.Replace(winRow, `"product"`, `"productName"`, 1)),
		"a row with no ID":      msList(winRow, strings.Replace(winRow, `"cveNumber"`, `"number"`, 1)),
		"a row with an odd ID":  msList(winRow, strings.Replace(winRow, `ADV260003`, `ADV 1 <b>`, 1)),
		"a row with no fixes":   msList(winRow, strings.Replace(winRow, `"kbArticles":[]`, `"articles":[]`, 1)),
		"fixes that are null":   msList(winRow, strings.Replace(winRow, `"kbArticles":[]`, `"kbArticles":null`, 1)),
	} {
		if got, _, err := ParseMSProducts(body); err == nil {
			t.Errorf("%s: %d products and no error", what, len(got))
		}
	}
	// The count is not promised: without it the list is still read.
	if got, _, err := ParseMSProducts([]byte(`{"value":[` + winRow + `]}`)); err != nil || len(got) != 1 {
		t.Errorf("without a count: %d products, err %v", len(got), err)
	}
}

func TestParseMSAdvisories(t *testing.T) {
	got, err := ParseMSAdvisories(msList(
		`{"cveNumber":"ADV260003","cveTitle":"SMB AES-GMAC\u202e Signing (CVE-2026-126983)","exploited":"No","latestRevisionDate":"2026-12-23T08:00:00-08:00","unformattedDescription":"see CVE-2020-1"}`,
		`{"cveNumber":"ADV200006","cveTitle":"Type 1 Font Parsing","exploited":"Yes","latestRevisionDate":"2020-04-14T07:00:00Z"}`,
		`{"cveNumber":"ADV260002","cveTitle":"Guidance"}`))
	if err != nil || len(got) != 3 {
		t.Fatalf("%d advisories, err %v", len(got), err)
	}
	a := got["ADV260003"]
	if a.Title != "SMB AES-GMAC Signing (CVE-2026-126983)" || !slices.Equal(a.CVEs, []string{"CVE-2026-126983"}) || a.Exploited ||
		!a.Revised.Equal(time.Date(2026, 12, 23, 16, 0, 0, 0, time.UTC)) {
		t.Errorf("%+v", a)
	}
	if !got["ADV200006"].Exploited || got["ADV260002"].Exploited || !got["ADV260002"].Revised.IsZero() {
		t.Errorf("exploited or date: %+v", got)
	}
	ok := `{"cveNumber":"ADV260003","cveTitle":"T","exploited":"No"}`
	for what, body := range map[string][]byte{
		"not JSON":              []byte("x"),
		"empty":                 msList(),
		"a second page":         []byte(`{"@odata.nextLink":"n","value":[` + ok + `]}`),
		"a count that is off":   []byte(`{"@odata.count":9,"value":[` + ok + `]}`),
		"no exploited anywhere": msList(`{"cveNumber":"ADV260003","cveTitle":"T"}`),
		"an unknown exploited":  msList(ok, `{"cveNumber":"ADV260004","cveTitle":"T","exploited":"Limited attacks"}`),
		"a row with no title":   msList(ok, `{"cveNumber":"ADV260004","exploited":"No"}`),
		"a row with no ID":      msList(ok, `{"cveTitle":"T","exploited":"No"}`),
	} {
		if got, err := ParseMSAdvisories(body); err == nil {
			t.Errorf("%s: %d advisories and no error", what, len(got))
		}
	}
}
