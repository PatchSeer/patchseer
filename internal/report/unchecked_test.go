package report

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/findings"
)

func uncheckedInput(checked, unchecked int) Input {
	in := base()
	in.Scan.ProgramsKnown, in.Scan.ProgramsChecked, in.Scan.ProgramsUnchecked = true, checked, unchecked
	in.Scan.WindowsChecked, in.Scan.BrowsersChecked = true, true
	for i := range unchecked {
		in.UncheckedPrograms = append(in.UncheckedPrograms, fmt.Sprintf("Program %03d", i))
	}
	return in
}

func TestNotAllClearWithUncheckedPrograms(t *testing.T) {
	html := render(t, uncheckedInput(41, 56))
	mustContain(t, html, "<h1>Nothing to fix in what was checked</h1>", `<header class="banner banner-clear"`,
		"41 of your 97 programs were checked, with Windows and your browsers. 56 programs are not checked yet: they are listed at the bottom of this page.",
		"Not checked yet (56)", "Program 000", "Program 055",
		"Send these to whoever gave you PatchSeer, or request them on GitHub (requests there are public).")
	mustNot(t, html, "All clear")
}

func TestUncheckedSentenceForms(t *testing.T) {
	for _, c := range []struct {
		name                       string
		checked, unchecked         int
		windows, browsers, noNames bool
		want                       string
	}{
		{"one unchecked", 3, 1, true, true, false, "3 of your 4 programs were checked, with Windows and your browsers. 1 program is not checked yet: it is listed at the bottom of this page."},
		{"windows only", 1, 2, true, false, false, "1 of your 3 programs was checked, with Windows. 2 programs"},
		{"browsers only", 0, 2, false, true, false, "0 of your 2 programs were checked, with your browsers. 2 programs"},
		{"neither", 0, 2, false, false, false, "0 of your 2 programs were checked. 2 programs"},
		{"names not readable", 1, 2, true, true, true, "2 programs are not checked yet."},
	} {
		t.Run(c.name, func(t *testing.T) {
			in := uncheckedInput(c.checked, c.unchecked)
			in.Scan.WindowsChecked, in.Scan.BrowsersChecked = c.windows, c.browsers
			if c.noNames {
				in.UncheckedPrograms = nil
			}
			html := render(t, in)
			mustContain(t, html, c.want)
			if c.noNames {
				mustNot(t, html, "listed at the bottom", `id="not-checked"`)
			}
		})
	}
}

func TestAllClearOnlyWhenNothingWasLeftOut(t *testing.T) {
	html := render(t, uncheckedInput(97, 0))
	mustContain(t, html, "<h1>All clear</h1>", "Nothing to fix now or soon.")
	mustNot(t, html, "in what was checked", `id="not-checked"`)
}

func TestUncheckedTitleKeepsWatchingAndUrgent(t *testing.T) {
	in := uncheckedInput(1, 2)
	in.Store = findings.Store{"CVE-1|x": {Advisory: "CVE-1", Item: "program:x|y", Product: "X", Tier: findings.Possibly, FirstSeen: at, LastSeen: at}}
	mustContain(t, render(t, in), "Nothing to fix in what was checked", "1 item being watched.")
	in.Store["CVE-2|x"] = &findings.Record{Advisory: "CVE-2", Item: "program:x|y", Product: "X", Tier: findings.Urgent, FirstSeen: at, LastSeen: at,
		Urgent: &findings.UrgentItem{ID: "U1", OpenedAt: at}}
	html := render(t, in)
	mustContain(t, html, "<h1>Urgent</h1>", `id="not-checked"`)
	mustNot(t, html, "in what was checked")
}

func TestHalvedReaderIsIncomplete(t *testing.T) {
	in := base()
	in.Scan.Readers = []Reader{{Name: "vscode", Status: "dropped_by_half"}}
	html := render(t, in)
	mustContain(t, html, "Scan incomplete: 1 list of installed software came back much shorter than last time", "banner-attention", "do not read it as safe")
	mustNot(t, html, "All clear")
	in.Scan.Readers = append(in.Scan.Readers, Reader{Name: "chrome", Status: "dropped_by_half"})
	mustContain(t, render(t, in), "2 lists of installed software came back much shorter than last time")
}

func TestUnreadFileIsSaid(t *testing.T) {
	in := base()
	in.Scan.Readers = []Reader{{Name: "lockfiles", Status: "ok", Unread: 2}, {Name: "vscode", Status: "ok", Unread: 1}}
	html := render(t, in)
	mustContain(t, html, "Nothing to fix in what was checked", "2 project files could not be read.", "1 file listing installed software could not be read.")
	mustNot(t, html, "All clear")
}

func TestOldStatusMakesNoClaimAboutPrograms(t *testing.T) {
	const old = `{"outcome":"ok","translations":{"watched":5,"needs_mapping":3},"watch_areas":{"windows":"checked"}}`
	var st statusFile
	if err := json.Unmarshal([]byte(old), &st); err != nil {
		t.Fatal(err)
	}
	if sc := st.scan(); sc.ProgramsKnown {
		t.Errorf("an older status must make no claim: %+v", sc)
	}
	const now = `{"outcome":"ok","translations":{"watched":5,"needs_mapping":3,"news_only":2},"watch_areas":{"windows":"checked","browsers":"not_present"},
		"readers":[{"reader":"lockfiles","status":"ok","unread":4}]}`
	st = statusFile{}
	if err := json.Unmarshal([]byte(now), &st); err != nil {
		t.Fatal(err)
	}
	sc := st.scan()
	if !sc.ProgramsKnown || sc.ProgramsChecked != 5 || sc.ProgramsUnchecked != 5 || !sc.WindowsChecked || sc.BrowsersChecked || sc.Readers[0].Unread != 4 {
		t.Errorf("scan = %+v", sc)
	}
}

func TestUncheckedNamesAreText(t *testing.T) {
	in := uncheckedInput(1, 0)
	in.Scan.ProgramsUnchecked = 302
	in.UncheckedPrograms = []string{"<b>x</b>", "bidi" + string(rune(0x202E)) + "name", strings.Repeat("L", 10000)}
	for i := range 299 {
		in.UncheckedPrograms = append(in.UncheckedPrograms, fmt.Sprintf("P%d", i))
	}
	html := render(t, in)
	mustContain(t, html, "&lt;b&gt;x&lt;/b&gt;", "bidiname", "and 2 more", strings.Repeat("L", 119)+string(rune(0x2026)))
	mustNot(t, html, "<b>x", string(rune(0x202E)), strings.Repeat("L", 121), "P298")
}

func TestNothingMatchedYet(t *testing.T) {
	in := base()
	in.LastMatched = time.Time{}
	in.Scan.Outcome = "offline"
	html := render(t, in)
	if n := strings.Count(html, "Not checked yet: no scan has finished its checks."); n != 3 {
		t.Errorf("%d sections say it, want 3", n)
	}
	mustNot(t, html, "Nothing known-exploited", "Nothing else needs", "Nothing lower-priority", "All clear")
}

func TestDocumentsTitle(t *testing.T) {
	in := uncheckedInput(41, 56)
	in.Scan.Areas, in.Scan.WindowsChecked = []string{"windows"}, false
	in.Scan.DocsListed, in.Scan.DocsPending = 4170, 2970
	html := render(t, in)
	mustContain(t, html, "<h1>Scan incomplete: 1,200 of 4,170 Windows documents read</h1>", "banner-attention",
		"1,200 of 4,170 Windows documents read so far. Each scan reads more of them.")
	mustNot(t, html, "All clear", "Nothing to fix in what was checked")
	in.Scan.RecordsListed, in.Scan.RecordsPending = 1826, 1426 // a new PC has both to read
	mustContain(t, render(t, in), "400 of 1826 known-exploited records and 1,200 of 4,170 Windows documents read so far. Each scan reads more of them.")
}

func TestDocumentCountsFromTheFile(t *testing.T) {
	st := statusFile{}
	if err := json.Unmarshal([]byte(`{"outcome":"ok","records":{"msrc_listed":4170,"msrc_pending":2970},"watch_areas":{"windows":"not_fully_checked"}}`), &st); err != nil {
		t.Fatal(err)
	}
	if sc := st.scan(); sc.DocsListed != 4170 || sc.DocsPending != 2970 {
		t.Errorf("%+v", sc)
	}
}
