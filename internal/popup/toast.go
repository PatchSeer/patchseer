// Package popup builds PatchSeer's Windows pop-ups and shows them (pop-ups plan, 2026-12-14). A
// pop-up is two lines of text and one link, to the report page on this PC. Nothing here touches the
// network, and showing one never registers or changes anything.
package popup

import (
	"encoding/xml"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/patchseer/patchseer/internal/textsafe"
)

// AppID is the sender PatchSeer's pop-ups are shown under. `patchseer install` registers it, and
// `uninstall` removes it; a scan only looks whether it is there.
const AppID = "PatchSeer"

// Toast is one pop-up. Open is the absolute path of report.html, which a click opens.
type Toast struct{ Title, Body, Open string }

// Result is what became of a pop-up: fixed words, which status.json carries as they are. Shown means
// Windows accepted it; Windows cannot say whether anyone saw it.
type Result string

const (
	Shown           Result = "shown"
	TurnedOff       Result = "turned_off"     // for PatchSeer
	AllTurnedOff    Result = "all_turned_off" // for every program
	BlockedByPolicy Result = "blocked_by_policy"
	NotRegistered   Result = "not_registered"
	Failed          Result = "failed"
	Unsupported     Result = "unsupported"
)

// Program is one program an urgent pop-up speaks of. Malicious means it is itself the threat (a
// browser extension or package listed as malware), so it is to be removed, not updated.
// NoPatch means there is no update out for it yet.
type Program struct {
	Name      string
	Malicious bool
	NoPatch   bool
}

// UrgentToast says what is wrong with programs (each once, at least one).
func UrgentToast(programs []Program, open string) Toast {
	bad := 0
	for _, p := range programs {
		if p.Malicious {
			bad++
		}
	}
	if len(programs) == 1 {
		name := "PatchSeer: " + shownName(programs[0].Name)
		if bad == 1 {
			return Toast{Title: name + " is flagged as malicious", Body: "Remove it. Click to see how.", Open: open}
		}
		if programs[0].NoPatch {
			return Toast{Title: name + " is under active attack", Body: "There is no fix yet. Click to see what to do.", Open: open}
		}
		return Toast{Title: name + " is under active attack", Body: "Update it now. Click to see what to do.", Open: open}
	}
	what := "need action now"
	switch bad {
	case 0:
		what = "are under active attack"
	case len(programs):
		what = "are flagged as malicious"
	}
	var names []string
	for _, p := range programs[:min(2, len(programs))] {
		names = append(names, shownName(p.Name))
	}
	body := strings.Join(names, ", ")
	if k := len(programs) - 2; k > 0 {
		body += fmt.Sprintf(" and %d more", k)
	}
	return Toast{Title: fmt.Sprintf("PatchSeer: %d programs %s", len(programs), what), Body: body + ". Click to see what to do.", Open: open}
}

// WeeklyToast says that n programs have something to fix.
func WeeklyToast(n int, open string) Toast {
	need := "programs need"
	if n == 1 {
		need = "program needs"
	}
	return Toast{Title: fmt.Sprintf("PatchSeer: %d %s attention.", n, need), Body: "Click to see what to do.", Open: open}
}

// VersionToast says that a newer PatchSeer is out. version has been checked to be of our form.
func VersionToast(version, open string) Toast {
	return Toast{Title: "PatchSeer " + version + " is out", Body: "Click to see how to update.", Open: open}
}

// TestToast is what `patchseer popup-test` shows.
func TestToast(open string) Toast {
	return Toast{Title: "PatchSeer: test pop-up", Body: "Nothing is wrong.", Open: open}
}

const nameLimit = 60 // characters of a program's name, the ellipsis included

// shownName makes a program's name, which is untrusted, fit to show: one line, no control or
// direction-changing characters, at most nameLimit characters.
func shownName(s string) string {
	s, _ = textsafe.Clean(s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > nameLimit {
		s = strings.TrimSpace(string(r[:nameLimit-1])) + "\u2026"
	}
	if s == "" {
		return "a program"
	}
	return s
}

// XML is the pop-up in Windows' own form. All text is escaped, so it can add no element, button or
// link of its own.
func (t Toast) XML() (string, error) {
	link, err := fileLink(t.Open)
	if err != nil {
		return "", err
	}
	return `<toast activationType="protocol" launch="` + escapeXML(link) + `"><visual><binding template="ToastGeneric"><text>` +
		escape(t.Title) + `</text><text>` + escape(t.Body) + `</text></binding></visual></toast>`, nil
}

func escape(s string) string {
	s, _ = textsafe.Clean(s)
	return escapeXML(s)
}

// escapeXML alone is for the link, which nobody reads and which must name the folder exactly: some
// folder names hold a zero-width joiner, and cleaned text has none.
func escapeXML(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s)) // a strings.Builder never fails
	return b.String()
}

// absolute is C:\... or \\server\share\..., not a \\?\ or \\.\ device path.
var absolute = regexp.MustCompile(`^([A-Za-z]:/|//[^/?.][^/]*/[^/]+/)`)

// fileLink is path as a file: link. As in the Start menu file, only the characters a link gives a
// meaning are encoded: Windows decoded percent-encoded letters in its old code page there (live
// test, 2026-12-14).
func fileLink(path string) (string, error) {
	p := strings.ReplaceAll(path, `\`, "/")
	if !absolute.MatchString(p) || slices.Contains(strings.Split(p, "/"), "..") {
		return "", errors.New("the report's path is not a plain absolute path")
	}
	p = strings.NewReplacer("%", "%25", "#", "%23", " ", "%20").Replace(p)
	if strings.HasPrefix(p, "//") {
		return "file:" + p, nil
	}
	return "file:///" + p, nil
}
