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

// pc is Windows 11 26H1 x64 at 28000.3231.
func pc() []inventory.Item {
	w := win("28000.3231", "windows11", "x64")
	w[0].Extra["display_version"] = "26H1"
	return w
}

var mine = advisory.WindowsEdition{Family: "windows11", Release: "26H1", Arch: "x64"}

func adv(e advisory.WindowsEdition, impact string, builds ...advisory.WindowsBuild) []advisory.MSProduct {
	return []advisory.MSProduct{{Advisory: "ADV260003", Edition: e, Impact: impact, Builds: builds}}
}

func details(exploited bool) map[string]advisory.MSAdvisory {
	return map[string]advisory.MSAdvisory{"ADV260003": {ID: "ADV260003", Title: "SMB Signing (CVE-2026-126983)", CVEs: []string{"CVE-2026-126983"},
		Exploited: exploited, Revised: time.Date(2026, 12, 23, 16, 0, 0, 0, time.UTC)}}
}

func TestMSAdvisoryWithNoFix(t *testing.T) {
	fs, cov := MSAdvisories(pc(), adv(mine, "Spoofing"), details(false), nil, nil)
	if len(fs) != 1 || cov.Area != AreaWindows || cov.Status != StatusChecked || cov.Examined != 1 || len(cov.Causes) != 0 {
		t.Fatalf("%d findings, %+v", len(fs), cov)
	}
	f := fs[0]
	if f.Advisory != "ADV260003" || !slices.Equal(f.Aliases, []string{"CVE-2026-126983"}) || f.Item != "windows" || f.Reader != "windows" ||
		f.Tier != findings.AffectsYou || f.Reason != findings.ReasonAffected || !f.NoPatch || f.Fixed != "" || f.Product != "Windows 11 26H1" ||
		f.Installed != "28000.3231" || f.What != "SMB Signing (CVE-2026-126983)" ||
		!slices.Equal(f.Inputs, []string{"msrc-advisories", "msrc-advisory-products"}) ||
		!slices.Equal(f.Links, []string{"https://msrc.microsoft.com/update-guide/vulnerability/ADV260003"}) {
		t.Fatalf("%+v", f)
	}
	if !strings.HasPrefix(f.Do, "Microsoft's advisory lists no fix yet.") || !strings.Contains(f.Do, "last changed 2026-12-23") || strings.Contains(f.Do, "Windows Update") {
		t.Errorf("what to do: %q", f.Do)
	}
}

// Only a flaw on this PC: a notice, another release, another processor and an older Windows give nothing.
func TestMSAdvisoryNotAboutThisPC(t *testing.T) {
	for what, ps := range map[string][]advisory.MSProduct{
		"a hardening notice":  adv(mine, "Not a Vulnerability"),
		"defense in depth":    adv(mine, "defense in depth"),
		"another release":     adv(advisory.WindowsEdition{Family: "windows11", Release: "26H2", Arch: "x64"}, "Spoofing"),
		"another processor":   adv(advisory.WindowsEdition{Family: "windows11", Release: "26H1", Arch: "arm64"}, "Spoofing"),
		"Windows 10":          adv(advisory.WindowsEdition{Family: "windows10", Release: "26H1", Arch: "x64"}, "Spoofing"),
		"a server":            adv(advisory.WindowsEdition{Family: "server", Release: "2025"}, "Spoofing"),
		"a fix already here":  adv(mine, "Spoofing", advisory.WindowsBuild{Build: 28000, Revision: 3231}),
		"a fix from long ago": adv(mine, "Spoofing", advisory.WindowsBuild{Build: 28000, Revision: 3000}),
	} {
		if fs, cov := MSAdvisories(pc(), ps, details(true), nil, nil); len(fs) != 0 || cov.Status != StatusChecked || len(cov.Limits) != 0 {
			t.Errorf("%s: %+v %+v", what, fs, cov)
		}
	}
	// No impact at all: no card, and counted, so a list that stops saying it is noticed.
	if fs, cov := MSAdvisories(pc(), adv(mine, ""), details(false), nil, nil); len(fs) != 0 || !maps.Equal(cov.Limits, map[string]int{"ms_advisory_without_impact": 1}) {
		t.Errorf("no impact: %+v %+v", fs, cov)
	}
	if fs, cov := MSAdvisories(nil, adv(mine, "Spoofing"), details(false), nil, nil); len(fs) != 0 || cov.Status != StatusNotPresent {
		t.Errorf("no Windows item: %+v %+v", fs, cov)
	}
}

func TestMSAdvisoryExploitedIsUrgent(t *testing.T) {
	fs, _ := MSAdvisories(pc(), adv(mine, "Spoofing"), details(true), nil, nil)
	if len(fs) != 1 || fs[0].Tier != findings.Urgent || fs[0].Reason != findings.ReasonExploitedAffected || !fs[0].NoPatch || slices.Contains(fs[0].Inputs, "kev") {
		t.Fatalf("exploited by Microsoft's word: %+v", fs)
	}
	fs, _ = MSAdvisories(pc(), adv(mine, "Spoofing"), details(false), nil, map[string]bool{"CVE-2026-126983": true})
	if len(fs) != 1 || fs[0].Tier != findings.Urgent || !slices.Contains(fs[0].Inputs, "kev") {
		t.Fatalf("exploited by KEV: %+v", fs)
	}
}

func TestMSAdvisoryWithAFix(t *testing.T) {
	b := func(build, rev int) advisory.WindowsBuild { return advisory.WindowsBuild{Build: build, Revision: rev} }
	fs, _ := MSAdvisories(pc(), adv(mine, "Spoofing", b(28000, 3400), b(26100, 1)), details(false), nil, nil)
	if len(fs) != 1 || fs[0].Fixed != "28000.3400" || fs[0].NoPatch || fs[0].Tier != findings.AffectsYou || !strings.Contains(fs[0].Do, "28000.3400") {
		t.Fatalf("below the fix: %+v", fs)
	}
	// Two fixes for one build (an update and a hotpatch) that disagree about this PC: check, never silence.
	fs, _ = MSAdvisories(pc(), adv(mine, "Spoofing", b(28000, 3400), b(28000, 3200)), details(false), nil, nil)
	if len(fs) != 1 || fs[0].Tier != findings.Possibly || fs[0].Reason != findings.ReasonNotComparable || fs[0].NoPatch {
		t.Fatalf("between two fixes: %+v", fs)
	}
	other := adv(mine, "Spoofing")
	other[0].OtherFix = true
	for what, ps := range map[string][]advisory.MSProduct{"no readable build": other, "another build's": adv(mine, "Spoofing", b(26100, 99999))} {
		fs, _ = MSAdvisories(pc(), ps, details(false), nil, nil)
		if len(fs) != 1 || fs[0].Tier != findings.Possibly || fs[0].NoPatch || !strings.Contains(fs[0].Do, "Windows Update") {
			t.Errorf("a fix with %s: %+v", what, fs)
		}
		if fs, _ = MSAdvisories(pc(), ps, details(true), nil, nil); len(fs) != 1 || fs[0].Tier != findings.Urgent || fs[0].Reason != findings.ReasonExploitedUnknown {
			t.Errorf("exploited, a fix with %s: %+v", what, fs)
		}
	}
}

// A PC that does not say its release (old Windows 10 has no DisplayVersion), its processor or its
// family is told to check, once per advisory, never told nothing.
func TestMSAdvisoryUnknownPC(t *testing.T) {
	for _, field := range []string{"display_version", "arch", "family"} {
		w := pc()
		if w[0].Extra[field] = "unknown"; field == "display_version" {
			w[0].Extra[field] = ""
		}
		ps := append(adv(mine, "Spoofing"), adv(mine, "Spoofing")...)
		fs, _ := MSAdvisories(w, ps, details(false), nil, nil)
		if len(fs) != 1 || fs[0].Tier != findings.Possibly || fs[0].Reason != findings.ReasonNotComparable || !fs[0].NoPatch {
			t.Errorf("%s unknown: %+v", field, fs)
		}
	}
	// A server is told apart by its year.
	s := win("26100.1", "server", "x64")
	s[0].Extra["product_name"], s[0].Extra["display_version"] = "Windows Server 2025 Datacenter", "24H2"
	if fs, _ := MSAdvisories(s, adv(advisory.WindowsEdition{Family: "server", Release: "2025"}, "Spoofing"), details(false), nil, nil); len(fs) != 1 || fs[0].Product != "Windows Server 2025" {
		t.Errorf("server 2025: %+v", fs)
	}
	if fs, _ := MSAdvisories(s, adv(advisory.WindowsEdition{Family: "server", Release: "2022"}, "Spoofing"), details(false), nil, nil); len(fs) != 0 {
		t.Errorf("server 2022 on 2025: %+v", fs)
	}
}

// Microsoft's document for the CVE the title names speaks for the flaw once it has this PC's build:
// one card, not two, and none when the PC has the fix.
func TestMSAdvisoryLeavesItToTheCVEsDocument(t *testing.T) {
	doc := func(build int) map[string]records.MSRCEntry {
		return map[string]records.MSRCEntry{"2026/msrc_cve-2026-126983.json": {Doc: advisory.MSRCDoc{CVE: "CVE-2026-126983",
			Windows: []advisory.WindowsFix{{Family: "windows11", Arch: "x64", Build: build, Revision: 1}}}}}
	}
	if fs, _ := MSAdvisories(pc(), adv(mine, "Spoofing"), details(false), doc(28000), nil); len(fs) != 0 {
		t.Errorf("the document has this build's fix: %+v", fs)
	}
	if fs, _ := MSAdvisories(pc(), adv(mine, "Spoofing"), details(false), doc(26100), nil); len(fs) != 1 {
		t.Errorf("the document has only another build's fix: %+v", fs)
	}
}

func TestMSAdvisoryNotRead(t *testing.T) {
	unread := []advisory.MSProduct{{Advisory: "ADV260003", Unread: true, Impact: "Spoofing"}}
	if fs, cov := MSAdvisories(pc(), unread, details(false), nil, nil); len(fs) != 0 || !slices.Equal(cov.Causes, []string{"ms_advisory_product_unread"}) {
		t.Errorf("a Windows name not understood: %+v %+v", fs, cov)
	}
	// Beside older releases only, the odd name may be this PC's: the card and the cause.
	old := adv(advisory.WindowsEdition{Family: "windows11", Release: "25H2", Arch: "x64"}, "Spoofing")
	if fs, cov := MSAdvisories(pc(), append(old, unread...), details(false), nil, nil); len(fs) != 1 || !slices.Equal(cov.Causes, []string{"ms_advisory_product_unread"}) {
		t.Errorf("a name not understood beside an older release: %+v %+v", fs, cov)
	}
	// Another row names this PC: the advisory speaks for it, and the odd name is no gap.
	if fs, cov := MSAdvisories(pc(), append(unread, adv(mine, "Spoofing")...), details(false), nil, nil); len(fs) != 1 || len(cov.Causes) != 0 {
		t.Errorf("this PC is named too: %+v %+v", fs, cov)
	}
	// Products without the advisory's own facts: the card is there, and the gap (exploited or not) is said.
	fs, cov := MSAdvisories(pc(), adv(mine, "Spoofing"), nil, nil, nil)
	if len(fs) != 1 || fs[0].What == "" || !slices.Equal(cov.Causes, []string{"ms_advisory_details_missing"}) {
		t.Errorf("no details: %+v %+v", fs, cov)
	}
}

// An advisory written before this PC's release existed: nothing shows the newer release is safe, so the
// PC is told to check. One that names a newer release, or fixed the older one, left this PC out.
func TestMSAdvisoryNamesOnlyOlderReleases(t *testing.T) {
	w11 := func(release string) advisory.WindowsEdition {
		return advisory.WindowsEdition{Family: "windows11", Release: release, Arch: "x64"}
	}
	old := adv(w11("25H2"), "Spoofing")
	fs, _ := MSAdvisories(pc(), old, details(false), nil, nil)
	if len(fs) != 1 || fs[0].Tier != findings.Possibly || !fs[0].NoPatch || !strings.Contains(fs[0].Do, "older releases of Windows than yours") {
		t.Fatalf("only an older release: %+v", fs)
	}
	if fs, _ := MSAdvisories(pc(), old, details(true), nil, nil); len(fs) != 1 || fs[0].Tier != findings.Urgent || fs[0].Reason != findings.ReasonExploitedUnknown {
		t.Errorf("exploited: %+v", fs)
	}
	for what, ps := range map[string][]advisory.MSProduct{
		"a newer release is named too": append(adv(w11("26H2"), "Spoofing"), old...),
		"a notice names this release":  append(adv(mine, "Not a Vulnerability"), old...),
		"the older release has a fix":  adv(w11("25H2"), "Spoofing", advisory.WindowsBuild{Build: 26200, Revision: 1}),
		"only Windows 10":              adv(advisory.WindowsEdition{Family: "windows10", Release: "22H2", Arch: "x64"}, "Spoofing"),
	} {
		if fs, _ := MSAdvisories(pc(), ps, details(true), nil, nil); len(fs) != 0 {
			t.Errorf("%s: %+v", what, fs)
		}
	}
}

// A PC that does not say its release is told apart by its build, when the lists show whose build it is.
func TestMSAdvisoryBuildNamesTheRelease(t *testing.T) {
	w10 := func(id, release string, builds ...advisory.WindowsBuild) advisory.MSProduct {
		return advisory.MSProduct{Advisory: id, Edition: advisory.WindowsEdition{Family: "windows10", Release: release, Arch: "x64"}, Impact: "Spoofing", Builds: builds}
	}
	fixed := []advisory.MSProduct{w10("ADV230002", "1607", advisory.WindowsBuild{Build: 14393, Revision: 6167}),
		w10("ADV230002", "1809", advisory.WindowsBuild{Build: 17763, Revision: 4737}), w10("ADV230002", "22H2", advisory.WindowsBuild{Build: 19045, Revision: 3324})}
	if fs, _ := MSAdvisories(win("17763.9000", "windows10", "x64"), fixed, details(false), nil, nil); len(fs) != 0 {
		t.Errorf("it has its own build's fix: %+v", fs)
	}
	if fs, _ := MSAdvisories(win("17763.100", "windows10", "x64"), fixed, details(false), nil, nil); len(fs) != 1 || fs[0].Fixed != "17763.4737" {
		t.Errorf("below its own build's fix: %+v", fs)
	}
	if fs, _ := MSAdvisories(win("17134.100", "windows10", "x64"), fixed, details(false), nil, nil); len(fs) != 1 || fs[0].Tier != findings.Possibly || fs[0].NoPatch {
		t.Errorf("a build in no list: %+v", fs)
	}
	// What one advisory shows about the build serves the next.
	all := append(fixed, w10("ADV260003", "1809"))
	if fs, _ := MSAdvisories(win("17763.9000", "windows10", "x64"), all, details(false), nil, nil); len(fs) != 1 || !fs[0].NoPatch || fs[0].Tier != findings.AffectsYou {
		t.Errorf("no fix for its release: %+v", fs)
	}
}

// Two flaws in one advisory, one of them fixed here: the other has no fix.
func TestMSAdvisoryNoFixBesideAFix(t *testing.T) {
	ps := append(adv(mine, "Spoofing"), adv(mine, "Information Disclosure", advisory.WindowsBuild{Build: 28000, Revision: 1})...)
	if fs, _ := MSAdvisories(pc(), ps, details(true), nil, nil); len(fs) != 1 || !fs[0].NoPatch || fs[0].Tier != findings.Urgent {
		t.Errorf("%+v", fs)
	}
}

// The processor unknown: the fix for one kind is here, the other kind's cannot be read. Check.
func TestMSAdvisoryUnsureForOneProcessor(t *testing.T) {
	w := pc()
	w[0].Extra["arch"] = "unknown"
	ps := adv(mine, "Spoofing", advisory.WindowsBuild{Build: 28000, Revision: 3000})
	ps = append(ps, advisory.MSProduct{Advisory: "ADV260003", Edition: advisory.WindowsEdition{Family: "windows11", Release: "26H1", Arch: "arm64"}, Impact: "Spoofing", OtherFix: true})
	if fs, _ := MSAdvisories(w, ps, details(false), nil, nil); len(fs) != 1 || fs[0].Tier != findings.Possibly || fs[0].NoPatch {
		t.Errorf("%+v", fs)
	}
	if fs, _ := MSAdvisories(pc(), ps, details(false), nil, nil); len(fs) != 0 {
		t.Errorf("an x64 PC with the fix: %+v", fs)
	}
}

// Exploited, with no impact given: shown, not only counted.
func TestMSAdvisoryExploitedWithoutImpact(t *testing.T) {
	if fs, _ := MSAdvisories(pc(), adv(mine, ""), details(true), nil, nil); len(fs) != 1 || fs[0].Tier != findings.Urgent {
		t.Errorf("%+v", fs)
	}
}

// Microsoft's two sources about one flaw: exploited by either one's word is exploited, whichever makes
// the card, and the inputs a card needs to resolve are always the same.
func TestExploitedByEitherSource(t *testing.T) {
	doc := func(exploited bool, build int) map[string]records.MSRCEntry {
		return map[string]records.MSRCEntry{"a": {Doc: advisory.MSRCDoc{CVE: "CVE-2026-126983", Exploited: exploited,
			Windows: []advisory.WindowsFix{{Family: "windows11", Arch: "x64", Build: build, Revision: 9999}}}}}
	}
	for range 20 { // a map's order must not decide
		fs, _ := MSAdvisories(pc(), adv(mine, "Spoofing"), details(false), doc(true, 26100), map[string]bool{"CVE-2026-126983": true})
		if len(fs) != 1 || fs[0].Tier != findings.Urgent || !slices.Equal(fs[0].Inputs, []string{MSAdvisoriesSource, MSProductsSource}) {
			t.Fatalf("the document says exploited: %+v", fs)
		}
	}
	docs := doc(false, 28000)
	fs, _ := Windows(pc(), WithExploited(docs, details(true)), nil)
	if len(fs) != 1 || fs[0].Tier != findings.Urgent {
		t.Errorf("the advisory says exploited: %+v", fs)
	}
	if docs["a"].Doc.Exploited {
		t.Error("the stored document was changed")
	}
}

// Review Focus 1: a monthly update changes the build, not the flaw. A card set aside stays set aside,
// and comes back when a fix is named or attackers start.
func TestNoPatchSetAsideSurvivesAMonthlyUpdate(t *testing.T) {
	at := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	yes := func(findings.Record) bool { return true }
	run := func(s findings.Store, day int, version string, ps []advisory.MSProduct, exploited bool) *findings.Record {
		w := pc()
		w[0].Version = version
		fs, _ := MSAdvisories(w, ps, details(exploited), nil, nil)
		s.Apply(at.AddDate(0, 0, day), fs, yes)
		return s[findings.Key("ADV260003", "windows")]
	}
	start := func() findings.Store {
		s := findings.Store{}
		run(s, 0, "28000.3231", adv(mine, "Spoofing"), false)
		if _, err := s.SetAside([]string{findings.UrgentID(findings.Key("ADV260003", "windows"))}, "read it", at); err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := start()
	if r := run(s, 20, "28000.3400", adv(mine, "Spoofing"), false); !r.IsSetAside(at.AddDate(0, 0, 20)) {
		t.Fatalf("a monthly update brought it back: %+v", r.SetAside)
	}
	r := run(s, 21, "28000.3400", adv(mine, "Spoofing", advisory.WindowsBuild{Build: 28000, Revision: 3500}), false)
	if r.IsSetAside(at.AddDate(0, 0, 21)) || r.SetAside.Ended != findings.EndedFix {
		t.Fatalf("a fix is named: %+v", r.SetAside)
	}
	if r := run(start(), 1, "28000.3231", adv(mine, "Spoofing"), true); r.IsSetAside(at.AddDate(0, 0, 1)) || r.SetAside.Ended != findings.EndedUrgent {
		t.Fatalf("attackers started: %+v", r.SetAside)
	}
}
