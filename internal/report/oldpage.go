package report

import (
	"crypto/sha256"
	"encoding/base64"
	"html/template"
	"strings"
	"time"

	"github.com/patchseer/patchseer/internal/textsafe"
)

// oldPageScript is the one script on the page (Question 2, 2026-12-25). A page cannot know today's date
// without one, so a page whose scans stopped would stay green for ever. It reads the finish time that the
// scan wrote and the clock, and past 48 hours (or when the finish time is more than 24 hours ahead) it
// shows the banner that says so in place of the scan's own. It looks again every 10 minutes, for a page
// left open. It is a constant: no text, fetched or local, ever reaches it.
const oldPageScript = `(function(){var o=document.getElementById("old"),s=document.getElementById("scan");function look(){var age=Date.now()-Date.parse(o.getAttribute("data-finished"));` +
	`if(age>48*36e5||-age>24*36e5){o.hidden=false;s.hidden=true;document.title="This page is out of date \u2014 PatchSeer"}}look();setInterval(look,6e5)})()`

// pagePolicy lets that one script run, by its hash, and nothing else on the page.
var pagePolicy = func() string {
	sum := sha256.Sum256([]byte(oldPageScript))
	return "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; font-src 'none'; script-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) +
		"'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'"
}()

// oldView is the banner of a page that has become old, hidden until the script shows it.
type oldView struct {
	Finished, Since, Command, Again string
	Script                          template.JS
}

// oldPage is nil for a page no scan is on, which claims nothing, and for one that says scans have
// stopped, which must stay as it is.
func oldPage(in Input, now time.Time, loc *time.Location) *oldView {
	if in.Scan == nil || in.StatusMissing || in.StatusUnreadable || in.SettingsProblem != "" {
		return nil
	}
	t, ok := parseTime(in.Scan.FinishedAt)
	if !ok {
		t = now
	}
	v := &oldView{Finished: t.UTC().Format(time.RFC3339), Since: t.In(loc).Format("2 January 2006, 15:04"), Script: oldPageScript}
	switch {
	case in.Practice: // it shows nothing that acts on the real installation
	case scheduled(in):
		v.Command, v.Again = RunNowCommand, "If that does not work, download PatchSeer again and double-click it."
	default: // no scheduled run on record: the command would have nothing to start
		v.Again = "To scan again, download PatchSeer and double-click it."
	}
	return v
}

// settingsLine says what is wrong with settings.json. The text is one of the settings loader's own; it
// is cleaned all the same, because one of them ends in what the operating system said.
func settingsLine(problem string) string {
	s, _ := textsafe.Clean(problem)
	s = strings.TrimPrefix(s, "settings.json invalid: ")
	s = strings.TrimSuffix(strings.TrimPrefix(s, "settings.json "), ".")
	for _, verb := range []string{"is ", "has ", "holds ", "cannot ", "uses "} {
		if strings.HasPrefix(s, verb) {
			s = "it " + s
			break
		}
	}
	return "There is a mistake in settings.json: " + s + ". PatchSeer cannot scan until it is corrected."
}
