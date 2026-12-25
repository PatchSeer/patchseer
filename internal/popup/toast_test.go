package popup

import (
	"encoding/xml"
	"strings"
	"testing"
	"unicode/utf8"
)

const page = `C:\Users\Friend\security-digest\report.html`

func attacked(names ...string) (ps []Program) {
	for _, n := range names {
		ps = append(ps, Program{Name: n})
	}
	return ps
}

func TestUrgentToastTexts(t *testing.T) {
	bad := func(n string) Program { return Program{Name: n, Malicious: true} }
	for _, c := range []struct {
		programs    []Program
		title, body string
	}{
		{attacked("Chrome"), "PatchSeer: Chrome is under active attack", "Update it now. Click to see what to do."},
		{attacked("Chrome", "7-Zip"), "PatchSeer: 2 programs are under active attack", "Chrome, 7-Zip. Click to see what to do."},
		{attacked("A", "B", "C", "D", "E"), "PatchSeer: 5 programs are under active attack", "A, B and 3 more. Click to see what to do."},
		{[]Program{{Name: "Windows", NoPatch: true}}, "PatchSeer: Windows is under active attack", "There is no fix yet. Click to see what to do."},
		{[]Program{bad("Coupons")}, "PatchSeer: Coupons is flagged as malicious", "Remove it. Click to see how."},
		{[]Program{bad("A"), bad("B")}, "PatchSeer: 2 programs are flagged as malicious", "A, B. Click to see what to do."},
		{[]Program{{Name: "A"}, bad("B"), {Name: "C"}}, "PatchSeer: 3 programs need action now", "A, B and 1 more. Click to see what to do."},
	} {
		got := UrgentToast(c.programs, page)
		if got.Title != c.title || got.Body != c.body || got.Open != page {
			t.Errorf("%v: %+v", c.programs, got)
		}
	}
}

func TestWeeklyToastTexts(t *testing.T) {
	for n, title := range map[int]string{1: "PatchSeer: 1 program needs attention.", 4: "PatchSeer: 4 programs need attention."} {
		if got := WeeklyToast(n, page); got.Title != title || got.Body != "Click to see what to do." {
			t.Errorf("%d: %+v", n, got)
		}
	}
	if got := TestToast(page); got.Title != "PatchSeer: test pop-up" || got.Body != "Nothing is wrong." {
		t.Errorf("test pop-up: %+v", got)
	}
}

type parsed struct {
	XMLName    xml.Name `xml:"toast"`
	Activation string   `xml:"activationType,attr"`
	Launch     string   `xml:"launch,attr"`
	Text       []string `xml:"visual>binding>text"`
}

func parse(t *testing.T, x string) parsed {
	t.Helper()
	var p parsed
	if err := xml.Unmarshal([]byte(x), &p); err != nil {
		t.Fatalf("%v in %q", err, x)
	}
	return p
}

// Review Focus 1: a crafted program name can add nothing to the pop-up.
func TestToastXMLEscapesUntrustedNames(t *testing.T) {
	bidi, esc := string(rune(0x202E)), string(rune(0x1B))
	for _, name := range []string{
		`x</text><action content="Run" arguments="calc"/><text>`, `a & b <image src="http://x"/>`,
		`" launch="calc.exe`, "ev" + bidi + "il" + esc + "[31m", "two\nlines\tand tab", strings.Repeat("\u00e9", 10_000), "]]>", "", " \n ",
	} {
		for _, toast := range []Toast{UrgentToast(attacked(name), page), UrgentToast(attacked(name, name, "c"), page)} {
			x, err := toast.XML()
			if err != nil {
				t.Fatal(err)
			}
			p := parse(t, x)
			names, launches := map[string]int{}, 0
			d := xml.NewDecoder(strings.NewReader(x))
			for tok, err := d.Token(); err == nil; tok, err = d.Token() {
				if s, ok := tok.(xml.StartElement); ok {
					names[s.Name.Local]++
					for _, a := range s.Attr {
						if a.Name.Local == "launch" {
							launches++
						}
					}
				}
			}
			if len(names) != 4 || names["toast"] != 1 || names["visual"] != 1 || names["binding"] != 1 || names["text"] != 2 {
				t.Errorf("%.40q: elements %v", name, names)
			}
			if p.Launch != "file:///C:/Users/Friend/security-digest/report.html" || launches != 1 {
				t.Errorf("%.40q: %d links, launch %q", name, launches, p.Launch)
			}
			for _, s := range p.Text {
				if strings.ContainsAny(s, bidi+esc+"\n\t") || utf8.RuneCountInString(s) > 2*60+60 {
					t.Errorf("%.40q: shown as %q", name, s)
				}
			}
		}
	}
	if got := UrgentToast(attacked(strings.Repeat("\u00e9", 100)), page).Title; got != "PatchSeer: "+strings.Repeat("\u00e9", 59)+"\u2026 is under active attack" {
		t.Errorf("a long name is cut to %q", got)
	}
	if got := UrgentToast(attacked(" \n "), page).Title; got != "PatchSeer: a program is under active attack" {
		t.Errorf("an empty name is shown as %q", got)
	}
}

func TestToastOpensTheReportByFileLink(t *testing.T) {
	for open, want := range map[string]string{
		page:                               "file:///C:/Users/Friend/security-digest/report.html",
		`D:\my files\a#b 100%\report.html`: "file:///D:/my%20files/a%23b%20100%25/report.html",
		"C:\\Users\\Jos\u00e9 & \u674e\\report.html": "file:///C:/Users/Jos\u00e9%20&%20\u674e/report.html",
		`\\nas\share\report.html`:                    "file://nas/share/report.html",
		// A zero-width joiner is part of some names; without it the folder does not exist.
		"C:\\Users\\a\u200db\u200cc\\report.html": "file:///C:/Users/a\u200db\u200cc/report.html",
		`C:\it's & <b>\report.html`:               "file:///C:/it's%20&%20<b>/report.html",
	} {
		x, err := TestToast(open).XML()
		if err != nil {
			t.Errorf("%s: %v", open, err)
			continue
		}
		if p := parse(t, x); p.Activation != "protocol" || p.Launch != want {
			t.Errorf("%s: %q %q, want %q", open, p.Activation, p.Launch, want)
		}
	}
	for _, open := range []string{"", "report.html", `C:report.html`, `\report.html`, `C:\a\..\b\report.html`, "https://example.com/report.html", `\\?\C:\report.html`} {
		if x, err := TestToast(open).XML(); err == nil {
			t.Errorf("%q was accepted: %s", open, x)
		}
	}
}

func TestVersionToast(t *testing.T) {
	if got, want := VersionToast("v0.2.0", `C:\x\report.html`), (Toast{Title: "PatchSeer v0.2.0 is out", Body: "Click to see how to update.", Open: `C:\x\report.html`}); got != want {
		t.Errorf("%+v, want %+v", got, want)
	}
}
