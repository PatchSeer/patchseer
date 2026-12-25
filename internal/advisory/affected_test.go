package advisory

import "testing"

// chromeOldShape is a synthetic record with the shape of Chrome's older CNA records (CVE-2018-17463; a
// structure-only check on 2026-10-27 found 328 such ranges among the stored records): no defaultStatus,
// a lower bound of "unspecified" and a lessThan limit. The second real 3c run read Chrome 156.0.8078.48
// as "could not be compared" against 16 such records, each urgent through KEV.
const chromeOldShape = `{"cveMetadata": {"cveId": "CVE-2018-17463", "state": "PUBLISHED"},
 "containers": {"cna": {"affected": [{"vendor": "Google", "product": "Chrome",
  "versions": [{"version": "unspecified", "lessThan": "70.0.3538.64", "status": "affected", "versionType": "custom"}]}]}}}`

func TestEvaluateUnspecifiedLowerBound(t *testing.T) {
	r, err := ParseCVERecord([]byte(chromeOldShape))
	if err != nil {
		t.Fatal(err)
	}
	chrome := product(t, r, "cna", "Chrome")
	for _, c := range []struct {
		name, installed string
		v               Verdict
		fixed           string
	}{
		{"past the limit: the limit decides", "156.0.8078.48", NotAffected, ""},
		{"at the limit", "70.0.3538.64", NotAffected, ""},
		{"control: below the limit is affected, from the start", "69.0.3497.100", Affected, "70.0.3538.64"},
	} {
		if v, fixed := chrome.Evaluate(c.installed); v != c.v || fixed != c.fixed {
			t.Errorf("%s: %s %q, want %s %q", c.name, v, fixed, c.v, c.fixed)
		}
	}
	// Every spelling the no-limit rule reads as unspecified means "from the start" under a limit.
	for _, lower := range []string{"unspecified", "Unspecified", "*", "unknown", " n/a "} {
		p := Product{Versions: []Range{{Version: lower, LessThan: "2.0", Status: "affected"}}}
		if v, _ := p.Evaluate("3.0"); v != NotAffected {
			t.Errorf("%q, past the limit: %s", lower, v)
		}
		if v, fixed := p.Evaluate("1.5"); v != Affected || fixed != "2.0" {
			t.Errorf("%q, below the limit: %s %q", lower, v, fixed)
		}
	}
	// lessThanOrEqual (Adobe's CVE-2023-21608 ranges) reads the same, and a limit that cannot be
	// compared ("None", that record's fourth range) still makes the product Unknown.
	le := Range{Version: "unspecified", LessThanOrEqual: "22.003.20282", VersionType: "custom", Status: "affected"}
	if v, _ := (Product{Versions: []Range{le}}).Evaluate("26.002.21931"); v != NotAffected {
		t.Errorf("past a lessThanOrEqual limit: %s", v)
	}
	if v, _ := (Product{Versions: []Range{le}}).Evaluate("22.003.20282"); v != Affected {
		t.Errorf("control: at a lessThanOrEqual limit: %s", v)
	}
	none := Range{Version: "unspecified", LessThanOrEqual: "None", VersionType: "custom", Status: "affected"}
	if v, _ := (Product{Versions: []Range{le, none}}).Evaluate("26.002.21931"); v != Unknown {
		t.Errorf("control: a limit that cannot be compared: %s", v)
	}
	// With a default of affected above the limit, the cause is now "newer than every range it lists".
	newer := Product{DefaultStatus: "affected", Versions: []Range{{Version: "unspecified", LessThan: "2.0", Status: "affected"}}}
	if v, _ := newer.Evaluate("3.0"); v != Unknown || !newer.NewerThanListed("3.0") {
		t.Errorf("default affected past an unspecified start: %s, NewerThanListed %v", v, newer.NewerThanListed("3.0"))
	}
	// "Introduced in 5.0" written with an unspecified start (a range marked unaffected, default affected; review
	// of f063c72): below the limit is not affected, and above it the default decides, since an unaffected range
	// places the boundary itself (the 2026-10-22 amendment).
	introduced := Product{DefaultStatus: "affected", Versions: []Range{{Version: "unspecified", LessThan: "5.0", Status: "unaffected"}}}
	if v, _ := introduced.Evaluate("4.0"); v != NotAffected {
		t.Errorf("before the introduction: %s", v)
	}
	if v, _ := introduced.Evaluate("6.0"); v != Affected || introduced.NewerThanListed("6.0") {
		t.Errorf("control: after the introduction: %s, NewerThanListed %v", v, introduced.NewerThanListed("6.0"))
	}
}

// adobeYearShape is a synthetic record with the shape of Adobe's CVE-2021-28550 record (a structure-only
// check, 2026-10-27): Acrobat Reader's tracks written with a four-digit year (2021.001.20150 for what
// Acrobat itself reports as 21.001.20150), each from an unspecified start, then a "None" limit. The
// first live runs after f063c72 read Acrobat 26.002.21931 as affected: 26 < 2021.
const adobeYearShape = `{"cveMetadata": {"cveId": "CVE-2021-28550", "state": "PUBLISHED"},
 "containers": {"cna": {"affected": [{"vendor": "Adobe", "product": "Acrobat Reader",
  "versions": [{"version": "unspecified", "lessThanOrEqual": "2020.001.30020", "status": "affected", "versionType": "custom"},
   {"version": "unspecified", "lessThanOrEqual": "2021.001.20150", "status": "affected", "versionType": "custom"},
   {"version": "unspecified", "lessThanOrEqual": "2017.011.30194", "status": "affected", "versionType": "custom"},
   {"version": "unspecified", "lessThanOrEqual": "None", "status": "affected", "versionType": "custom"}]}]}}}`

// A version led by a four-digit year and one led by a number below 100 are never compared: the year
// may be the same release written long (Adobe) or a later scheme (a vendor moving from 15.x to
// 2023.x), and which one a record means cannot be told.
func TestEvaluateYearStyleAgainstShort(t *testing.T) {
	r, err := ParseCVERecord([]byte(adobeYearShape))
	if err != nil {
		t.Fatal(err)
	}
	if v, fixed := product(t, r, "cna", "Acrobat Reader").Evaluate("26.002.21931"); v != Unknown || fixed != "" {
		t.Errorf("Acrobat 26 against year-style tracks: %s %q, want unknown", v, fixed)
	}
	aff := func(rs ...Range) Product { return Product{Versions: rs} }
	for _, c := range []struct {
		name      string
		p         Product
		installed string
		v         Verdict
		fixed     string
	}{
		{"a year-style limit", aff(Range{Version: "unspecified", LessThanOrEqual: "2021.001.20150", VersionType: "custom", Status: "affected"}), "26.002.21931", Unknown, ""},
		{"a short limit, a year-style install", aff(Range{Version: "0", LessThan: "15.0.7", Status: "affected"}), "2023.0.7", Unknown, ""},
		{"a year-style lower bound", aff(Range{Version: "2023.0.0", LessThan: "2023.0.6", Status: "affected"}), "15.0.5", Unknown, ""},
		{"a year-style exact version", aff(Range{Version: "2021.001.20150", Status: "affected"}), "21.001.20150", Unknown, ""},
		{"a year-style series", aff(Range{Version: "2023.0.*", LessThan: "2023.0.6", Status: "affected"}), "15.0.5", Unknown, ""},
		{"control: year style on both sides, inside", aff(Range{Version: "2023.0.0", LessThan: "2023.0.6", Status: "affected"}), "2023.0.5", Affected, "2023.0.6"},
		{"control: year style on both sides, past the fix", aff(Range{Version: "2023.0.0", LessThan: "2023.0.6", Status: "affected"}), "2023.0.7", NotAffected, ""},
		{"threshold: 99 is short", aff(Range{Version: "0", LessThan: "2021.1", Status: "affected"}), "99.0", Unknown, ""},
		{"threshold: 100 is not short", aff(Range{Version: "0", LessThan: "2021.1", Status: "affected"}), "100.0", Affected, "2021.1"},
		{"threshold: 1990 is a year", aff(Range{Version: "0", LessThan: "1990.1", Status: "affected"}), "26.0", Unknown, ""},
		{"threshold: 1989 is not a year", aff(Range{Version: "0", LessThan: "1989.1", Status: "affected"}), "26.0", Affected, "1989.1"},
		{"threshold: 2099 is a year", aff(Range{Version: "0", LessThan: "2099.1", Status: "affected"}), "26.0", Unknown, ""},
		{"threshold: 2100 is not a year", aff(Range{Version: "0", LessThan: "2100.1", Status: "affected"}), "26.0", Affected, "2100.1"},
		{"a leading v, as version.Loose reads it", aff(Range{Version: "0", LessThan: "v2021.1", Status: "affected"}), "26.0", Unknown, ""},
		{"a leading V, as version.Loose reads it", aff(Range{Version: "0", LessThan: "V2021.1", Status: "affected"}), "26.0", Unknown, ""},
		// Review of 70d9f27: a start spelled out as zeros is "from the start", like "0", so year style on both
		// sides of the limit still decides (no version is below 0.0.0).
		{"a spelled-out zero start, past a year-style fix", aff(Range{Version: "0.0.0", LessThan: "2023.0.6", Status: "affected"}), "2023.0.7", NotAffected, ""},
		{"a spelled-out zero start, before a year-style fix", aff(Range{Version: "0.0", LessThan: "2023.0.6", Status: "affected"}), "2023.0.5", Affected, "2023.0.6"},
		{"threshold: a year-style install against 99 is mixed", aff(Range{Version: "0", LessThan: "99.0", Status: "affected"}), "2023.0", Unknown, ""},
		{"threshold: a year-style install against 100 compares", aff(Range{Version: "0", LessThan: "100.0", Status: "affected"}), "2023.0", NotAffected, ""},
		// A range that cannot be compared does not stop the reading: a later range the version is in decides.
		{"a later range marked unaffected decides", aff(Range{Version: "unspecified", LessThanOrEqual: "2021.001.20150", Status: "affected"},
			Range{Version: "26.002.21931", Status: "unaffected"}), "26.002.21931", NotAffected, ""},
		{"a later range marked affected decides", aff(Range{Version: "unspecified", LessThanOrEqual: "2021.001.20150", Status: "affected"},
			Range{Version: "unspecified", LessThan: "26.003.0", Status: "affected"}), "26.002.21931", Affected, "26.003.0"},
		{"a later range decides after a year-style exact version", aff(Range{Version: "2021.001.20150", Status: "affected"},
			Range{Version: "unspecified", LessThan: "26.003.0", Status: "affected"}), "26.002.21931", Affected, "26.003.0"},
	} {
		if v, fixed := c.p.Evaluate(c.installed); v != c.v || fixed != c.fixed {
			t.Errorf("%s: %s %q, want %s %q", c.name, v, fixed, c.v, c.fixed)
		}
	}
}

func TestEvaluateDefaultAffectedOutsideRanges(t *testing.T) {
	aff := func(rs ...Range) Product { return Product{DefaultStatus: "affected", Versions: rs} }
	track20 := Range{Version: "20.0", LessThanOrEqual: "20.005.30514", Status: "affected"}
	track17 := Range{Version: "17.0", LessThanOrEqual: "17.011.30199", Status: "affected"}
	cases := []struct {
		name      string
		p         Product
		installed string
		v         Verdict
	}{
		{"below every range: the default stands", aff(track20), "19.010.20069", Affected},
		{"between two ranges: the default stands", aff(track17, track20), "19.010.20069", Affected},
		{"above two ranges", aff(track17, track20), "23.001.20093", Unknown},
		{"at a lessThan limit is above the range", aff(Range{Version: "0", LessThan: "2.0", Status: "affected"}), "2.0", Unknown},
		{"an n/a lower bound: the limit decides", aff(Range{Version: "n/a", LessThanOrEqual: "20.005.30514", Status: "affected"}), "26.002.21931", Unknown},
		{"above an exact version", aff(Range{Version: "1.2.3", Status: "affected"}), "1.2.4", Unknown},
		{"below an exact version", aff(Range{Version: "1.2.3", Status: "affected"}), "1.2.2", Affected},
		{"above a series and its limit", aff(Range{Version: "8.3.*", LessThan: "8.3.36", Status: "affected"}), "8.4.0", Unknown},
		{"in the series past its limit", aff(Range{Version: "8.3.*", LessThan: "8.3.36", Status: "affected"}), "8.3.40", Unknown},
		{"above a series without a limit", aff(Range{Version: "8.3.*", Status: "affected"}), "8.4.0", Unknown},
		{"below a series", aff(Range{Version: "8.3.*", Status: "affected"}), "8.2.9", Affected},
		// A range marked unaffected places the boundary itself, so the default above it is the record's word:
		// "introduced in 5.0" (review, 2026-10-22) and a list of fixed versions keep today's reading.
		{"above an unaffected range: the record placed the boundary", aff(Range{Version: "0", LessThan: "5.0", Status: "unaffected"}), "6.0", Affected},
		{"above an unaffected fixed version", aff(Range{Version: "2.5.1", Status: "unaffected"}), "2.6", Affected},
		{"above an affected and an unaffected range", aff(track20, Range{Version: "21.0", LessThan: "22.0", Status: "unaffected"}), "26.0", Affected},
		{"no ranges: the default claims every version", aff(), "99.0", Affected},
	}
	for _, c := range cases {
		if v, _ := c.p.Evaluate(c.installed); v != c.v {
			t.Errorf("%s: %s, want %s", c.name, v, c.v)
		}
	}
}

func TestEvaluateRules(t *testing.T) {
	cases := []struct {
		name      string
		p         Product
		installed string
		v         Verdict
	}{
		{"wildcard limit", Product{Versions: []Range{{Version: "2.0", LessThanOrEqual: "2.*", Status: "affected"}}}, "2.5", Unknown},
		{"git versions", Product{Versions: []Range{{Version: "abc123", LessThan: "def456", VersionType: "git", Status: "affected"}}}, "1.0", Unknown},
		{"default affected", Product{DefaultStatus: "affected"}, "1.0", Affected},
		{"exact version", Product{Versions: []Range{{Version: "1.2.3", Status: "affected"}}}, "1.2.3", Affected},
		{"exact version, other installed", Product{Versions: []Range{{Version: "1.2.3", Status: "affected"}}}, "1.2.4", NotAffected},
		{"lessThanOrEqual includes the limit", Product{Versions: []Range{{Version: "1.0", LessThanOrEqual: "1.4", Status: "affected"}}}, "1.4", Affected},
		{"unaffected All", Product{Versions: []Range{{Version: "All", Status: "unaffected"}}}, "9.9", NotAffected},
		{"installed version not comparable", Product{Versions: []Range{{Version: "1.0", LessThan: "2.0", Status: "affected"}}}, "build-77", Unknown},
	}
	for _, c := range cases {
		if v, _ := c.p.Evaluate(c.installed); v != c.v {
			t.Errorf("%s: %s, want %s", c.name, v, c.v)
		}
	}
}

func TestEvaluateSeveralTracksFromAnOpenStart(t *testing.T) { // Review Focus 3; found 2026-10-27
	open := func(limit string) Range { return Range{Version: "unspecified", LessThan: limit, Status: "affected"} }
	tracks := Product{Versions: []Range{open("102.15"), open("115.2")}}
	reversed := Product{Versions: []Range{open("115.2"), open("102.15")}}
	for _, p := range []Product{tracks, reversed} {
		for _, c := range []struct {
			installed string
			v         Verdict
			fixed     string
		}{
			{"102.20", Unknown, ""},       // past the 102 track's fix, below the 115 track's: cannot be placed
			{"101.0", Affected, "102.15"}, // inside both tracks: the lowest fix
			{"115.2", NotAffected, ""},    // past every limit
		} {
			if v, fixed := p.Evaluate(c.installed); v != c.v || fixed != c.fixed {
				t.Errorf("%v at %s: %s %q, want %s %q", p.Versions, c.installed, v, fixed, c.v, c.fixed)
			}
		}
	}
	// Explicit starts place each track: outside both is not affected (control: unchanged).
	explicit := Product{Versions: []Range{{Version: "102.0", LessThan: "102.15", Status: "affected"}, {Version: "115.0", LessThan: "115.2", Status: "affected"}}}
	if v, _ := explicit.Evaluate("102.20"); v != NotAffected {
		t.Errorf("explicit tracks at 102.20: %s", v)
	}
	// One explicit start beside one open start: the open one is still ambiguous past the other's fix.
	mixed := Product{Versions: []Range{{Version: "102.0", LessThan: "102.15", Status: "affected"}, open("115.2")}}
	if v, _ := mixed.Evaluate("102.20"); v != Unknown {
		t.Errorf("mixed at 102.20: %s", v)
	}
	// A lessThanOrEqual limit is the last affected version: at it is not past it, and its fix is unnamed.
	le := Product{Versions: []Range{{Version: "unspecified", LessThanOrEqual: "102.14", Status: "affected"}, open("115.2")}}
	if v, fixed := le.Evaluate("102.14"); v != Affected || fixed != "" {
		t.Errorf("at a lessThanOrEqual limit: %s %q", v, fixed)
	}
	if v, _ := le.Evaluate("102.15"); v != Unknown {
		t.Errorf("past a lessThanOrEqual limit: %s", v)
	}
	// Chrome's empty [fix, fix) ranges for two builds (probe finding 7's shape, twice).
	chrome := Product{Versions: []Range{{Version: "120.0.6099.109", LessThan: "120.0.6099.109", Status: "affected"}, {Version: "121.0.6167.85", LessThan: "121.0.6167.85", Status: "affected"}}}
	if v, _ := chrome.Evaluate("120.0.6099.200"); v != Unknown {
		t.Errorf("Chrome between two fixed builds: %s", v)
	}
	if v, fixed := chrome.Evaluate("119.0.6045.199"); v != Affected || fixed != "120.0.6099.109" {
		t.Errorf("Chrome below both: %s %q", v, fixed)
	}
	// One open range alone is unchanged (TestEvaluateUnspecifiedLowerBound keeps passing).
	if v, fixed := (Product{Versions: []Range{open("115.2")}}).Evaluate("102.20"); v != Affected || fixed != "115.2" {
		t.Errorf("one track: %s %q", v, fixed)
	}
	// Past one track's fix but sharing its leading number with the containing range's limit: on that
	// track, affected as today (PostgreSQL's per-major shape written from zero).
	pg := Product{Versions: []Range{{Version: "0", LessThan: "15.9", Status: "affected"}, {Version: "0", LessThan: "16.5", Status: "affected"}}}
	if v, fixed := pg.Evaluate("16.4"); v != Affected || fixed != "16.5" {
		t.Errorf("PostgreSQL 16.4: %s %q", v, fixed)
	}
	// The documented limit: minor-version tracks share a leading number, so they are not told apart.
	minor := Product{Versions: []Range{open("1.2.5"), open("1.3.2")}}
	if v, fixed := minor.Evaluate("1.2.9"); v != Affected || fixed != "1.3.2" {
		t.Errorf("minor tracks (unchanged from today): %s %q", v, fixed)
	}
}
