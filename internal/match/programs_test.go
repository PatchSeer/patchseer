package match

import (
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/advisory"
	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/records"
	"github.com/patchseer/patchseer/internal/translate"
)

func entry(name, publisher string, names ...[2]string) translate.Entry {
	e := translate.Entry{Key: translate.Key(name, publisher), Status: "watched", Confirmed: "test"}
	for _, n := range names {
		e.AdvisoryNames = append(e.AdvisoryNames, translate.AdvisoryName{Vendor: n[0], Product: n[1]})
	}
	return e
}

func program(name, publisher, version string) inventory.Item {
	return inventory.Item{Kind: inventory.KindProgram, Name: name, Publisher: publisher, Version: version}
}

// adobeShape has the shape of Adobe's CVE-2023-26369 record (synthetic; a structure-only check,
// 2026-10-22): one CNA product, default affected, one range for Acrobat 2020's track only.
func adobeShape() advisory.CVERecord {
	return advisory.CVERecord{ID: "CVE-2023-26369", State: "PUBLISHED", Products: []advisory.Product{{Container: "cna", Vendor: "Adobe",
		Name: "Acrobat Reader", DefaultStatus: "affected", Versions: []advisory.Range{{Version: "0", LessThanOrEqual: "20.005.30514", VersionType: "semver", Status: "affected"}}}}}
}

// The first real 3c run (2026-10-22) read Acrobat 26.002.21931, newer than every range of
// CVE-2023-26369, as exploited and affected. It is "check your version", and says why.
func TestProgramsDefaultAffectedAboveEveryRange(t *testing.T) {
	recs := map[string]records.CVEEntry{"CVE-2023-26369": {Record: adobeShape(), FetchedAt: time.Now()}}
	kev := []advisory.KEVEntry{{CVE: "CVE-2023-26369", Vendor: "Adobe", Product: "Acrobat and Reader"}}
	e := entry("Adobe Acrobat (64-bit)", "Adobe", [2]string{"Adobe", "Acrobat Reader"})
	for _, c := range []struct{ installed, reason, do string }{
		{"26.002.21931", findings.ReasonExploitedUnknown,
			"Check your version of Adobe Acrobat (64-bit): it is newer than every version the advisory lists, and the advisory calls unlisted versions affected"},
		{"20.005.30400", findings.ReasonExploitedAffected, "Update Adobe Acrobat (64-bit): the advisory names no fixed version"}, // control
		{"", findings.ReasonExploitedUnknown, "Check your version of Adobe Acrobat (64-bit): the advisory's version range could not be compared"},
	} {
		got, _ := Programs([]inventory.Item{program("Adobe Acrobat (64-bit)", "Adobe", c.installed)}, []translate.Entry{e}, kev, recs)
		if len(got) != 1 || got[0].Tier != findings.Urgent || got[0].Reason != c.reason || got[0].Fixed != "" || got[0].Do != c.do {
			t.Errorf("%q: %+v", c.installed, got)
		}
	}
}

// The first 3c run (2026-10-22) read Notepad++'s context-menu package, always 1.0.0.0, as Notepad++
// through its watched entry. A Store package with external content stands in for the desktop
// program and is never paired with an entry (Question 48; Review Focus 2). The record is synthetic,
// shaped as a CNA's: default affected, one range below the fix.
func TestProgramsNeverPairASparsePackage(t *testing.T) {
	r := advisory.CVERecord{ID: "CVE-2025-15556", State: "PUBLISHED", Products: []advisory.Product{{Container: "cna", Vendor: "Notepad++",
		Name: "Notepad++", DefaultStatus: "affected", Versions: []advisory.Range{{Version: "0", LessThan: "8.8.9", VersionType: "semver", Status: "affected"}}}}}
	recs := map[string]records.CVEEntry{"CVE-2025-15556": {Record: r, FetchedAt: time.Now()}}
	kev := []advisory.KEVEntry{{CVE: "CVE-2025-15556", Vendor: "Notepad++", Product: "Notepad++"}}
	e := entry("NotepadPlusPlus", "Notepad++", [2]string{"notepad++", "notepad++"})
	if e.Key != "notepadplusplus|notepad++" {
		t.Fatalf("key %q", e.Key)
	}
	store := func(extra map[string]string) inventory.Item {
		return inventory.Item{Kind: inventory.KindStoreApp, Name: "NotepadPlusPlus", Publisher: "Notepad++", Version: "1.0.0.0", Extra: extra}
	}
	if got, _ := Programs([]inventory.Item{store(map[string]string{"sparse": "1"})}, []translate.Entry{e}, kev, recs); len(got) != 0 {
		t.Errorf("a sparse package was paired with the watched entry: %+v", got)
	}
	// control: the same item without the flag is a product, and 1.0.0.0 is inside the range
	got, _ := Programs([]inventory.Item{store(map[string]string{})}, []translate.Entry{e}, kev, recs)
	if len(got) != 1 || got[0].Tier != findings.Urgent || got[0].Reason != findings.ReasonExploitedAffected {
		t.Errorf("control: %+v", got)
	}
}

// chromeOldShape has the shape of Chrome's older CNA records (synthetic; a structure-only check,
// 2026-10-27): no defaultStatus, a lower bound of "unspecified" and a lessThan limit.
func chromeOldShape() advisory.CVERecord {
	return advisory.CVERecord{ID: "CVE-2018-17463", State: "PUBLISHED", Products: []advisory.Product{{Container: "cna", Vendor: "Google",
		Name: "Chrome", Versions: []advisory.Range{{Version: "unspecified", LessThan: "70.0.3538.64", VersionType: "custom", Status: "affected"}}}}}
}

// The second real 3c run (2026-10-27) read Chrome 156.0.8078.48 as exploited and "could not be
// compared" against 16 records of this shape, each fixed years before. The limit decides.
func TestProgramsUnspecifiedLowerBound(t *testing.T) {
	recs := map[string]records.CVEEntry{"CVE-2018-17463": {Record: chromeOldShape(), FetchedAt: time.Now()}}
	kev := []advisory.KEVEntry{{CVE: "CVE-2018-17463", Vendor: "Google", Product: "Chromium V8"}}
	e := entry("Google Chrome", "Google LLC", [2]string{"Google", "Chrome"})
	if got, _ := Programs([]inventory.Item{program("Google Chrome", "Google LLC", "156.0.8078.48")}, []translate.Entry{e}, kev, recs); len(got) != 0 {
		t.Errorf("past the fix: %+v", got)
	}
	got, _ := Programs([]inventory.Item{program("Google Chrome", "Google LLC", "69.0.3497.100")}, []translate.Entry{e}, kev, recs) // control
	if len(got) != 1 || got[0].Tier != findings.Urgent || got[0].Reason != findings.ReasonExploitedAffected || got[0].Fixed != "70.0.3538.64" {
		t.Errorf("control, below the fix: %+v", got)
	}
}

// adobeYearShape has the shape of Adobe's CVE-2021-28550 record (synthetic; a structure-only check,
// 2026-10-27): Acrobat Reader's tracks written with a four-digit year, each from an unspecified start.
func adobeYearShape() advisory.CVERecord {
	tr := func(le string) advisory.Range {
		return advisory.Range{Version: "unspecified", LessThanOrEqual: le, VersionType: "custom", Status: "affected"}
	}
	return advisory.CVERecord{ID: "CVE-2021-28550", State: "PUBLISHED", Products: []advisory.Product{{Container: "cna", Vendor: "Adobe",
		Name: "Acrobat Reader", Versions: []advisory.Range{tr("2020.001.30020"), tr("2021.001.20150"), tr("2017.011.30194"), tr("None")}}}}
}

// The first live runs after f063c72 (2026-10-27) read Acrobat 26.002.21931 as exploited and affected
// by this record: 26 < 2021. It is "check your version" (urgent under KEV), and says so.
func TestProgramsYearStyleRecord(t *testing.T) {
	recs := map[string]records.CVEEntry{"CVE-2021-28550": {Record: adobeYearShape(), FetchedAt: time.Now()}}
	kev := []advisory.KEVEntry{{CVE: "CVE-2021-28550", Vendor: "Adobe", Product: "Acrobat and Reader"}}
	e := entry("Adobe Acrobat (64-bit)", "Adobe", [2]string{"Adobe", "Acrobat Reader"})
	got, _ := Programs([]inventory.Item{program("Adobe Acrobat (64-bit)", "Adobe", "26.002.21931")}, []translate.Entry{e}, kev, recs)
	want := "Check your version of Adobe Acrobat (64-bit): the advisory's version range could not be compared"
	if len(got) != 1 || got[0].Tier != findings.Urgent || got[0].Reason != findings.ReasonExploitedUnknown || got[0].Do != want {
		t.Errorf("%+v", got)
	}
}

// Question 25: a KEV entry naming an installed program whose record is not stored yet is held and
// counted, never urgent on a guess (its record arrives in a later run, newest first).
func TestProgramsMissingRecordIsNeverUrgentOnAGuess(t *testing.T) {
	got, cov := Programs([]inventory.Item{program("Thing", "Who", "1.0")}, []translate.Entry{entry("Thing", "Who", [2]string{"other", "thing"})},
		[]advisory.KEVEntry{{CVE: "CVE-2026-5555", Vendor: "Other", Product: "Thing"}}, map[string]records.CVEEntry{})
	if len(got) != 0 || cov.Status != "not_fully_checked" || cov.Examined != 0 {
		t.Fatalf("%+v %+v", got, cov)
	}
}

// Milestone 3e, Task 8 (Question 54): a record given up after four wrong answers is matched by its KEV
// names, as a record-less entry is ("check your version"); one still waited for is pending.
func TestProgramsGivenUpRecordIsCheckYourVersion(t *testing.T) {
	items := []inventory.Item{program("Thing", "Who", "1.0")}
	entries := []translate.Entry{entry("Thing", "Who", [2]string{"other", "thing"})}
	k := []advisory.KEVEntry{{CVE: "CVE-2026-5555", Vendor: "Other", Product: "Thing"}}
	got, _ := Programs(items, entries, k, map[string]records.CVEEntry{"CVE-2026-5555": {Failures: 4}})
	if len(got) != 1 || got[0].Tier != findings.Urgent || got[0].Reason != findings.ReasonExploitedUnknown {
		t.Fatalf("given up: %+v", got)
	}
	got, cov := Programs(items, entries, k, map[string]records.CVEEntry{"CVE-2026-5555": {Failures: 2}})
	if len(got) != 0 || cov.Status != StatusNotFullyChecked || cov.Causes[0] != "kev_records_pending" {
		t.Fatalf("still waited for: %+v %+v", got, cov)
	}
}
