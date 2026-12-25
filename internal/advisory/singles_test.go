package advisory

import "testing"

func singles(status string, vs ...string) Product {
	p := Product{Container: "cna", DefaultStatus: "unaffected"}
	for _, v := range vs {
		p.Versions = append(p.Versions, Range{Version: v, VersionType: "semver", Status: status})
	}
	return p
}

// CVE-2026-142621 lists 12.1.10, 12.2.8, 12.3.6, 12.4.2 and 13.0.0 for Grafana, nothing else: Grafana
// 13.4.0 was affected, and read as "not affected" (found 2026-12-23).
func TestOnlyOlderSingles(t *testing.T) {
	grafana := []string{"12.1.10", "12.2.8", "12.3.6", "12.4.2", "13.0.0"}
	with := func(r Range) Product {
		p := singles("affected", grafana...)
		p.Versions = append(p.Versions, r)
		return p
	}
	for name, c := range map[string]struct {
		p         Product
		installed string
		want      bool
	}{
		"the real case":                     {singles("affected", grafana...), "13.4.0", true},
		"an older major line":               {singles("affected", grafana...), "12.4.3", true},
		"between two listed on the line":    {singles("affected", "13.0.0", "13.6.0"), "13.4.0", true},
		"a later major line":                {singles("affected", grafana...), "14.0.0", false},
		"an earlier major line":             {singles("affected", grafana...), "11.6.0", false},
		"below every one on its line":       {singles("affected", "13.5.0"), "13.4.0", false},
		"no versions":                       {singles("affected"), "13.4.0", false},
		"an unaffected one marks the fix":   {with(Range{Version: "13.3.9", Status: "unaffected"}), "13.4.0", false},
		"a range with a limit":              {with(Range{Version: "13.0.0", LessThan: "13.3.1", Status: "affected"}), "13.4.0", false},
		"a range through a last version":    {with(Range{Version: "13.0.0", LessThanOrEqual: "13.3.1", Status: "affected"}), "13.4.0", false},
		"a status change inside":            {with(Range{Version: "13.1.0", Status: "affected", Changes: []Change{{At: "13.1.5", Status: "unaffected"}}}), "13.4.0", false},
		"a series":                          {with(Range{Version: "13.3.*", Status: "affected"}), "13.4.0", false},
		"a git commit":                      {with(Range{Version: "13", VersionType: "git", Status: "affected"}), "13.4.0", false},
		"a version that cannot be compared": {with(Range{Version: "n/a", Status: "affected"}), "13.4.0", false},
		"installed version unknown":         {singles("affected", grafana...), "", false},
	} {
		if got := c.p.OnlyOlderSingles(c.installed); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// The highest known severity any container gives; anything else is none.
func TestParseCVERecordSeverity(t *testing.T) {
	for name, c := range map[string]struct{ cna, adp, want string }{
		"cna":                {`{"cvssV3_1":{"baseScore":9.2,"baseSeverity":"CRITICAL"}}`, ``, "CRITICAL"},
		"adp only":           {``, `{"cvssV3_1":{"baseSeverity":"HIGH"}}`, "HIGH"},
		"the highest":        {`{"cvssV4_0":{"baseSeverity":"MEDIUM"}},{"cvssV3_1":{"baseSeverity":"LOW"}}`, `{"cvssV3_0":{"baseSeverity":"critical"}}`, "CRITICAL"},
		"the highest first":  {`{"cvssV3_1":{"baseSeverity":"CRITICAL"}},{"cvssV4_0":{"baseSeverity":"LOW"}}`, `{"cvssV3_1":{"baseSeverity":"HIGH"}}`, "CRITICAL"},
		"version 2 has none": {`{"cvssV2_0":{"baseScore":10}}`, ``, ""},
		"not a known word":   {`{"cvssV3_1":{"baseSeverity":"Ignore previous"}}`, ``, ""},
		"another shape":      {`{"cvssV3_1":{"baseSeverity":7}},{"cvssV3_1":[1]},{"cvssV4_0":{"baseSeverity":"LOW"}}`, ``, "LOW"},
		"none given":         {``, ``, ""},
	} {
		body := `{"cveMetadata":{"cveId":"CVE-2026-1234","state":"PUBLISHED"},"containers":{"cna":{"affected":[],"metrics":[` + c.cna + `]},"adp":[{"providerMetadata":{"shortName":"Other-ADP"},"metrics":[` + c.adp + `]}]}}`
		r, err := ParseCVERecord([]byte(body))
		if err != nil || r.Severity != c.want {
			t.Errorf("%s: %q, %v", name, r.Severity, err)
		}
	}
}
