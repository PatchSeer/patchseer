package match

import (
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/advisory"
	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/records"
)

func win(version, family, arch string) []inventory.Item {
	return []inventory.Item{{Kind: inventory.KindWindows, Name: "Windows", Version: version, Extra: map[string]string{"family": family, "arch": arch}}}
}

// Build ruling: with the family unknown, a revision below every candidate fix is affected whichever
// fix applies (urgent when exploited), not merely "possibly".
// Milestone 3e, Task 3 (Question 52; the plan review's C1): a document counts as read for this PC
// when nothing in it was left unparsed, or when it holds a parsed fix for the installed build. Its
// Unparsed counts every Windows edition it names, so "whole" alone would hold a fixed PC.
func TestWindowsReadsDocumentsForThisPC(t *testing.T) {
	fix := func(build, rev int) []advisory.WindowsFix {
		return []advisory.WindowsFix{{Family: "windows11", Arch: "x64", Build: build, Revision: rev}}
	}
	d := map[string]records.MSRCEntry{
		"2026/msrc_cve-2026-1.json": {Doc: advisory.MSRCDoc{CVE: "CVE-2026-1", Windows: fix(26200, 9711)}},              // whole
		"2026/msrc_cve-2026-2.json": {Doc: advisory.MSRCDoc{CVE: "CVE-2026-2", Windows: fix(26200, 9600), Unparsed: 1}}, // another edition unread
		"2026/msrc_cve-2026-3.json": {Doc: advisory.MSRCDoc{CVE: "CVE-2026-3", Windows: fix(26100, 9600), Unparsed: 1}}, // nothing for this build
		"2026/msrc_cve-2026-4.json": {Empty: true},
	}
	_, cov := Windows(win("26200.9700", "windows11", "x64"), d, nil)
	if !maps.Equal(cov.Read, map[string]bool{"CVE-2026-1": true, "CVE-2026-2": true}) || cov.Examined != 3 {
		t.Fatalf("read %v, examined %d", cov.Read, cov.Examined)
	}
	// The split (plan a61b5df): a partly-read document with no parsed fix for this build is a
	// gap (CVE-3, a cause); one that holds this build's fix is a counted note (CVE-2).
	other := map[string]int{"msrc_other_editions_unparsed": 1}
	if cov.Status != StatusNotFullyChecked || !slices.Equal(cov.Causes, []string{"msrc_unparsed_products"}) || !maps.Equal(cov.Limits, other) {
		t.Fatalf("with CVE-3: %+v", cov)
	}
	delete(d, "2026/msrc_cve-2026-3.json")
	// A whole document with nothing for this build (another Windows only) is neither a gap nor a note
	// (the second review's Minor 2: without it, a cause for every document with no candidate passed).
	d["2026/msrc_cve-2026-5.json"] = records.MSRCEntry{Doc: advisory.MSRCDoc{CVE: "CVE-2026-5", Windows: fix(26100, 9600)}}
	if _, cov := Windows(win("26200.9700", "windows11", "x64"), d, nil); cov.Status != StatusChecked || len(cov.Causes) != 0 || !maps.Equal(cov.Limits, other) || !cov.Read["CVE-2026-5"] {
		t.Fatalf("without CVE-3: %+v", cov)
	}
	// The installed version unreadable: nothing was compared, so nothing was read.
	if _, cov := Windows(win("26100", "windows11", "x64"), d, nil); len(cov.Read) != 0 {
		t.Fatalf("version unreadable: read %v", cov.Read)
	}
}

// Found 2026-10-28: a document that names only Windows-named apps (Defender, the Security App) is
// read for this PC and leaves the area checked, with a counted note per app (not compared).
func TestWindowsAppsAreANote(t *testing.T) {
	d := map[string]records.MSRCEntry{"2026/msrc_cve-2026-7.json": {Doc: advisory.MSRCDoc{CVE: "CVE-2026-7", Apps: 2}}}
	_, cov := Windows(win("26200.9700", "windows11", "x64"), d, nil)
	if cov.Status != StatusChecked || len(cov.Causes) != 0 || !maps.Equal(cov.Limits, map[string]int{"msrc_windows_app_not_compared": 2}) || !cov.Read["CVE-2026-7"] {
		t.Fatalf("%+v", cov)
	}
}

// An ordinary CVE Microsoft published before its fix (as CVE-2026-45585 was for three weeks): the same
// card as an advisory's, and the fix takes its place in the same record.
func TestWindowsCVEWithNoFix(t *testing.T) {
	doc := func(noFix []advisory.WindowsEdition, unparsed int, fixes ...advisory.WindowsFix) map[string]records.MSRCEntry {
		return map[string]records.MSRCEntry{"2026/msrc_cve-2026-9.json": {Changed: time.Date(2026, 5, 19, 7, 0, 0, 0, time.UTC),
			Doc: advisory.MSRCDoc{CVE: "CVE-2026-9", NoFix: noFix, Unparsed: unparsed, Windows: fixes}}}
	}
	other := advisory.WindowsEdition{Family: "windows11", Release: "26H2", Arch: "x64"}
	fs, cov := Windows(pc(), doc([]advisory.WindowsEdition{other, mine}, 1), nil)
	if len(fs) != 1 || !fs[0].NoPatch || fs[0].Tier != findings.AffectsYou || fs[0].Fixed != "" || fs[0].Product != "Windows 11 26H1" ||
		!slices.Equal(fs[0].Inputs, []string{"msrc-docs"}) || !strings.Contains(fs[0].Do, "last changed 2026-05-19") {
		t.Fatalf("%+v", fs)
	}
	if cov.Status != StatusChecked || !cov.Read["CVE-2026-9"] {
		t.Errorf("this PC's edition was read: %+v", cov)
	}
	if fs, _ := Windows(pc(), doc([]advisory.WindowsEdition{mine}, 0), map[string]bool{"CVE-2026-9": true}); len(fs) != 1 || fs[0].Tier != findings.Urgent || !fs[0].NoPatch || !slices.Contains(fs[0].Inputs, "kev") {
		t.Errorf("exploited: %+v", fs)
	}
	// Another edition without a fix is neither a card nor a gap.
	if fs, cov := Windows(pc(), doc([]advisory.WindowsEdition{other}, 0), nil); len(fs) != 0 || cov.Status != StatusChecked || len(cov.Limits) != 0 || !cov.Read["CVE-2026-9"] {
		t.Errorf("another edition: %+v %+v", fs, cov)
	}
	// Beside something unread it stays a gap: this PC's edition may be the unread one.
	if _, cov := Windows(pc(), doc([]advisory.WindowsEdition{other}, 1), nil); !slices.Equal(cov.Causes, []string{"msrc_unparsed_products"}) || cov.Read["CVE-2026-9"] {
		t.Errorf("another edition, one unread: %+v", cov)
	}
	// A fix for this build speaks, whatever else the document says.
	fix := advisory.WindowsFix{Family: "windows11", Arch: "x64", Build: 28000, Revision: 3400}
	if fs, _ := Windows(pc(), doc([]advisory.WindowsEdition{mine}, 0, fix), nil); len(fs) != 1 || fs[0].NoPatch || fs[0].Fixed != "28000.3400" {
		t.Errorf("with a fix: %+v", fs)
	}
	if fs, _ := Windows(win("28000.3231", "windows11", "x64"), doc([]advisory.WindowsEdition{mine}, 0), nil); len(fs) != 1 || fs[0].Tier != findings.Possibly || !fs[0].NoPatch {
		t.Errorf("a PC that does not say its release: %+v", fs)
	}
	fix.Revision = 3000 // one CVE, one flaw: a fix this PC has settles it
	if fs, _ := Windows(pc(), doc([]advisory.WindowsEdition{mine}, 0, fix), nil); len(fs) != 0 {
		t.Errorf("with the fix here: %+v", fs)
	}
	// The processor unknown: the fix for one kind is here, the other kind has none.
	arm := advisory.WindowsEdition{Family: "windows11", Release: "26H1", Arch: "arm64"}
	noArch := pc()
	noArch[0].Extra["arch"] = "unknown"
	fix.Revision = 3000
	if fs, _ := Windows(noArch, doc([]advisory.WindowsEdition{arm}, 0, fix), nil); len(fs) != 1 || fs[0].Tier != findings.Possibly || !fs[0].NoPatch {
		t.Errorf("processor unknown: %+v", fs)
	}
	if fs, _ := Windows(pc(), doc([]advisory.WindowsEdition{arm}, 0, fix), nil); len(fs) != 0 {
		t.Errorf("another processor: %+v", fs)
	}
	// Only an older release named: check. Beside a fix for a later build, the document knew this one.
	old := advisory.WindowsEdition{Family: "windows11", Release: "25H2", Arch: "x64"}
	if fs, _ := Windows(pc(), doc([]advisory.WindowsEdition{old}, 0), nil); len(fs) != 1 || fs[0].Tier != findings.Possibly || !strings.Contains(fs[0].Do, "older releases") {
		t.Errorf("only an older release: %+v", fs)
	}
	later := advisory.WindowsFix{Family: "windows11", Arch: "x64", Build: 28100, Revision: 1}
	if fs, _ := Windows(pc(), doc([]advisory.WindowsEdition{old}, 0, later), nil); len(fs) != 0 {
		t.Errorf("a later build named too: %+v", fs)
	}
	// A PC of unknown release gets one card for the flaw, not the advisory's too.
	unsaid := win("28000.3231", "windows11", "x64")
	one := doc([]advisory.WindowsEdition{mine}, 0)
	oe := one["2026/msrc_cve-2026-9.json"]
	oe.Doc.CVE = "CVE-2026-126983"
	one["2026/msrc_cve-2026-9.json"] = oe
	if fs, _ := MSAdvisories(unsaid, adv(mine, "Spoofing"), details(false), one, nil); len(fs) != 0 {
		t.Errorf("one flaw, two cards on a PC of unknown release: %+v", fs)
	}
	// The advisory whose title names this CVE adds no second card.
	d := doc([]advisory.WindowsEdition{mine}, 0)
	e := d["2026/msrc_cve-2026-9.json"]
	e.Doc.CVE = "CVE-2026-126983"
	d["2026/msrc_cve-2026-9.json"] = e
	if fs, _ := MSAdvisories(pc(), adv(mine, "Spoofing"), details(false), d, nil); len(fs) != 0 {
		t.Errorf("one flaw, two cards: %+v", fs)
	}
}

// Review Focus 4: the advisory's card becomes the CVE's when its fix comes: one record, its history
// kept, and a card set aside returns because a fix is named.
func TestAdvisoryCardBecomesTheCVEs(t *testing.T) {
	at := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	yes := func(findings.Record) bool { return true }
	docs := map[string]records.MSRCEntry{"2027/msrc_cve-2026-126983.json": {Doc: advisory.MSRCDoc{CVE: "CVE-2026-126983",
		Windows: []advisory.WindowsFix{{Family: "windows11", Arch: "x64", Build: 28000, Revision: 3400}}}}}
	run := func(s findings.Store, now time.Time, w []inventory.Item, docs map[string]records.MSRCEntry) findings.Changes {
		a, _ := MSAdvisories(w, adv(mine, "Spoofing"), details(false), docs, nil)
		b, _ := Windows(w, docs, nil)
		return s.Apply(now, append(a, b...), yes)
	}
	s := findings.Store{}
	run(s, at, pc(), nil)
	if _, err := s.SetAside([]string{findings.UrgentID(findings.Key("ADV260003", "windows"))}, "", at); err != nil {
		t.Fatal(err)
	}
	later := pc()
	later[0].Version = "28000.3300" // an update without this fix came in between
	c := run(s, at.AddDate(0, 0, 20), later, docs)
	r := s[findings.Key("CVE-2026-126983", "windows")]
	if len(s) != 1 || r == nil || c.Rekeyed != 1 || c.New != 0 || !r.FirstSeen.Equal(at) || r.NoPatch || r.Fixed != "28000.3400" {
		t.Fatalf("%d records, %+v, %+v", len(s), c, r)
	}
	if r.SetAside.Ended != findings.EndedFix {
		t.Errorf("came back because %q, want %q", r.SetAside.Ended, findings.EndedFix)
	}
}

// A document that never arrived is a blank entry: it is not a check (whole-program review R3).
func TestWindowsBlankDocumentsAreNotExamined(t *testing.T) {
	blank := map[string]records.MSRCEntry{"2026/msrc_cve-2026-1.json": {Failures: 1}, "2026/msrc_cve-2026-2.json": {Failures: records.MSRCMaxFailures}}
	_, cov := Windows(win("28000.1835", "windows11", "x64"), blank, nil)
	if cov.Examined != 0 || cov.Status != StatusNotFullyChecked || !slices.Contains(cov.Causes, "msrc_no_documents") || cov.Limits["msrc_document_given_up"] != 1 || cov.Read[""] {
		t.Errorf("%+v", cov)
	}
}
