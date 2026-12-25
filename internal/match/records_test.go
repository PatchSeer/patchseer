package match

import (
	"maps"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/advisory"
	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/translate"
)

// A bundle record with a default of affected and a version newer than every range: possibly
// affected (urgent when exploited), never "affects you", with the cause named.
func TestRecordsDefaultAffectedAboveEveryRange(t *testing.T) {
	recs := map[string]ProgramRecord{"CVE-2023-26369": {Record: adobeShape(), Seen: time.Now()}}
	e := entry("Adobe Acrobat (64-bit)", "Adobe", [2]string{"Adobe", "Acrobat Reader"})
	do := "Check your version of Adobe Acrobat (64-bit): it is newer than every version the advisory lists, and the advisory calls unlisted versions affected"
	for _, c := range []struct {
		installed string
		kev       bool
		tier      findings.Tier
		reason    string
		do        string
	}{
		{"26.002.21931", false, findings.Possibly, findings.ReasonNotComparable, do},
		{"26.002.21931", true, findings.Urgent, findings.ReasonExploitedUnknown, do},
		{"20.005.30400", false, findings.AffectsYou, findings.ReasonAffected, "Update Adobe Acrobat (64-bit): the advisory names no fixed version"}, // control
	} {
		got, _ := Records([]inventory.Item{program("Adobe Acrobat (64-bit)", "Adobe", c.installed)}, []translate.Entry{e}, recs, map[string]bool{"CVE-2023-26369": c.kev}, false, nil, time.Now())
		if len(got) != 1 || got[0].Tier != c.tier || got[0].Reason != c.reason || got[0].Do != c.do {
			t.Errorf("%q kev %v: %+v", c.installed, c.kev, got)
		}
	}
}

func TestRecordsCISAActiveIsExploited(t *testing.T) { // Question 33, with the field set
	body := `{"cveMetadata":{"cveId":"CVE-2026-4242","state":"PUBLISHED"},"containers":{"cna":{"affected":[{"vendor":"Thing Co","product":"Thing","versions":[{"version":"1.0","lessThan":"2.0","versionType":"semver","status":"affected"}]}]},
		"adp":[{"providerMetadata":{"shortName":"CISA-ADP"},"metrics":[{"other":{"type":"ssvc","content":{"options":[{"Exploitation":"active"}]}}}]}]}}`
	r, err := advisory.ParseCVERecord([]byte(body))
	if err != nil || r.Exploitation != "active" {
		t.Fatal(err)
	}
	e := entry("Thing", "Thing Co", [2]string{"thing co", "thing"})
	recs := map[string]ProgramRecord{"CVE-2026-4242": {Record: r, Seen: time.Now()}}
	got, _ := Records([]inventory.Item{program("Thing", "Thing Co", "1.5")}, []translate.Entry{e}, recs, nil, true, nil, time.Now())
	if len(got) != 1 || got[0].Tier != findings.Urgent || got[0].Reason != findings.ReasonExploitedAffected {
		t.Fatalf("active with the rule on: %+v", got)
	}
	got, _ = Records([]inventory.Item{program("Thing", "Thing Co", "1.5")}, []translate.Entry{e}, recs, nil, false, nil, time.Now())
	if len(got) != 1 || got[0].Tier != findings.AffectsYou {
		t.Fatalf("active with the rule off is affects-you: %+v", got)
	}
}

// Milestone 3e, Task 3 (Question 52): every stored record was read this run, a REJECTED one too (its
// item then resolves), and whether or not any watched program is installed.
func TestRecordsReadEveryStoredRecord(t *testing.T) {
	app := entry("Example App", "Example Corp", [2]string{"example", "example app"})
	names := func(vendor, product string) []advisory.Product {
		return []advisory.Product{{Container: "cna", Vendor: vendor, Name: product, Versions: []advisory.Range{{Version: "0", LessThan: "2.0", Status: "affected"}}}}
	}
	recs := map[string]ProgramRecord{
		"CVE-2026-1": {Record: advisory.CVERecord{ID: "CVE-2026-1", State: "PUBLISHED", Products: names("example", "example app")}},
		"CVE-2026-2": {Record: advisory.CVERecord{ID: "CVE-2026-2", State: "REJECTED"}},
		"CVE-2026-3": {Record: advisory.CVERecord{ID: "CVE-2026-3", State: "PUBLISHED", Products: names("other", "other product")}},
	}
	want := map[string]bool{"CVE-2026-1": true, "CVE-2026-2": true, "CVE-2026-3": true}
	items := []inventory.Item{program("Example App", "Example Corp", "1.0")}
	if _, cov := Records(items, []translate.Entry{app}, recs, nil, true, nil, time.Now()); !maps.Equal(cov.Read, want) {
		t.Fatalf("read %v", cov.Read)
	}
	if _, cov := Records(items, nil, recs, nil, true, nil, time.Now()); !maps.Equal(cov.Read, want) { // no watched pair
		t.Fatalf("no watched pair: read %v", cov.Read)
	}
}

// grafanaShape has the shape of CVE-2026-142621 (found 2026-12-23): single affected versions, no
// upper bound, everything else called unaffected. Grafana 13.4.0 was affected and nothing said so.
func grafanaShape(severity, exploitation string) advisory.CVERecord {
	p := advisory.Product{Container: "cna", Vendor: "Grafana", Name: "Grafana OSS", DefaultStatus: "unaffected"}
	for _, v := range []string{"12.1.10", "12.2.8", "12.3.6", "12.4.2", "13.0.0"} {
		p.Versions = append(p.Versions, advisory.Range{Version: v, VersionType: "semver", Status: "affected"})
	}
	return advisory.CVERecord{ID: "CVE-2026-142621", State: "PUBLISHED", Published: "2026-12-22", Severity: severity, Exploitation: exploitation, Products: []advisory.Product{p}}
}

func TestRecordsOnlySingleVersions(t *testing.T) {
	now := time.Date(2026, 12, 24, 8, 0, 0, 0, time.UTC)
	e := entry("GrafanaOSS", "Grafana Labs", [2]string{"grafana", "grafana oss"})
	run := func(r advisory.CVERecord, installed string, kev bool, at time.Time) []findings.Finding {
		got, _ := Records([]inventory.Item{program("GrafanaOSS", "Grafana Labs", installed)}, []translate.Entry{e},
			map[string]ProgramRecord{r.ID: {Record: r, Seen: at}}, map[string]bool{r.ID: kev}, true, nil, at)
		return got
	}
	for name, c := range map[string]struct {
		severity, exploitation string
		kev                    bool
		tier                   findings.Tier
		what                   string
	}{
		"high":           {"HIGH", "none", false, findings.Possibly, "CVE-2026-142621 names GrafanaOSS"},
		"no severity":    {"", "", false, findings.Possibly, "CVE-2026-142621 names GrafanaOSS"},
		"critical":       {"CRITICAL", "poc", false, findings.AffectsYou, "CVE-2026-142621 names GrafanaOSS, and is rated critical"},
		"CISA exploited": {"HIGH", "active", false, findings.AffectsYou, "Actively exploited: CVE-2026-142621"},
		"KEV exploited":  {"CRITICAL", "", true, findings.AffectsYou, "Actively exploited: CVE-2026-142621"},
	} {
		got := run(grafanaShape(c.severity, c.exploitation), "13.4.0", c.kev, now)
		if len(got) != 1 {
			t.Errorf("%s: %+v", name, got)
			continue
		}
		f := got[0]
		if f.Tier != c.tier || f.What != c.what || f.Reason != findings.ReasonSingleVersions || f.Fixed != "" || f.Installed != "13.4.0" ||
			f.Do != "Could not tell, check the advisory: it lists single versions of GrafanaOSS only, and does not say whether 13.4.0 is affected" {
			t.Errorf("%s: %+v", name, f)
		}
	}

	critical := grafanaShape("CRITICAL", "")
	if got := run(critical, "14.0.0", false, now); len(got) != 0 {
		t.Errorf("another major line: %+v", got)
	}
	if got := run(critical, "13.0.0", false, now); len(got) != 1 || got[0].Reason != findings.ReasonAffected {
		t.Errorf("a listed version is affected, as before: %+v", got)
	}
	published := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	if got := run(critical, "13.4.0", false, published.AddDate(0, 0, 30)); len(got) != 1 {
		t.Errorf("30 days old: %+v", got)
	}
	if got := run(critical, "13.4.0", false, published.AddDate(0, 0, 31)); len(got) != 0 {
		t.Errorf("31 days old: %+v", got)
	}
	critical.Published = ""
	if got := run(critical, "13.4.0", false, now); len(got) != 0 {
		t.Errorf("no publication date: %+v", got)
	}
}

// The card goes once the installed version goes up after the record was published: the scanner saw an
// older one since, in this finding or in another one of the same program.
func TestRecordsSingleVersionsGoneAfterAnUpdate(t *testing.T) {
	now := time.Date(2026, 12, 24, 8, 0, 0, 0, time.UTC)
	e := entry("GrafanaOSS", "Grafana Labs", [2]string{"grafana", "grafana oss"})
	other := "program:python|python software foundation"
	r := grafanaShape("CRITICAL", "") // published 2026-12-22
	for name, c := range map[string]struct {
		item, before string
		seen         time.Time
		installed    []string
		want         int
	}{
		"updated since":                    {"program:" + e.Key, "13.4.0", time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC), []string{"13.4.1"}, 0},
		"the same version":                 {"program:" + e.Key, "13.4.1", time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC), []string{"13.4.1"}, 1},
		"an older version came back":       {"program:" + e.Key, "13.5.0", time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC), []string{"13.4.1"}, 1},
		"updated before the record":        {"program:" + e.Key, "13.4.0", time.Date(2026, 12, 20, 20, 0, 0, 0, time.UTC), []string{"13.4.1"}, 1},
		"updated on the day it came out":   {"program:" + e.Key, "13.4.0", time.Date(2026, 12, 22, 20, 0, 0, 0, time.UTC), []string{"13.4.1"}, 1},
		"another program was updated":      {other, "3.14.10", time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC), []string{"13.4.1"}, 1},
		"the version before was not known": {"program:" + e.Key, "", time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC), []string{"13.4.1"}, 1},
		"the older one is still installed": {"program:" + e.Key, "13.4.0", time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC), []string{"13.4.0", "13.4.1"}, 2},
	} {
		var items []inventory.Item
		for _, v := range c.installed {
			items = append(items, program("GrafanaOSS", "Grafana Labs", v))
		}
		store := findings.Store{"CVE-2026-1|x": {Finding: findings.Finding{Advisory: "CVE-2026-1", Item: c.item, Installed: c.before}, LastSeen: c.seen}}
		got, _ := Records(items, []translate.Entry{e}, map[string]ProgramRecord{r.ID: {Record: r, Seen: now}}, nil, true, store, now)
		if len(got) != c.want {
			t.Errorf("%s: %d findings, want %d", name, len(got), c.want)
		}
	}
}
