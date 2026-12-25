package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const (
	newerNote = `<p class="callout"><strong>PatchSeer v0.2.0 is out.</strong> You have v0.1.0. Download <code>patchseer.exe</code> from <a href="https://github.com/patchseer/patchseer/releases/tag/v0.2.0" rel="noopener noreferrer" referrerpolicy="no-referrer">its release page</a>, then double-click it.</p>`
	staleNote = `<p class="callout">PatchSeer has not been able to check for a newer version of itself since 2026-10-14 07:00. You can look for yourself on <a href="https://github.com/patchseer/patchseer/releases" rel="noopener noreferrer" referrerpolicy="no-referrer">its releases page</a>.</p>`

	newerLine   = "PatchSeer v0.2.0 is out, and this is v0.1.0."
	stillFails  = "The last check for a newer one failed."
	currentLine = "No newer PatchSeer was out when last checked, 2026-10-20 07:00."
	failedLine  = "Could not check whether a newer PatchSeer is out (last answer: 2026-10-20 07:00). It tries again at the next scan."
	neverLine   = "Could not check whether a newer PatchSeer is out (no answer yet). It tries again at the next scan."
	ownLine     = "This PatchSeer was built from its code, so it is not compared with the published versions."
	offLine     = "The check for a newer PatchSeer is turned off in settings.json."
	notYetLine  = "Not checked yet whether a newer PatchSeer is out."
)

var releaseTexts = []string{newerNote, staleNote, newerLine, stillFails, currentLine, failedLine, neverLine, ownLine, offLine, notYetLine}

func releaseInput(state, latest, checked, failing string, failed int) Input {
	in := base()
	in.Now, in.Loc = time.Date(2026, 10, 21, 7, 0, 0, 0, time.UTC), time.UTC
	in.Scan.Version = "v0.1.0"
	in.Scan.Release = Release{State: state, Latest: latest, CheckedAt: checked, FailingSince: failing, FailedRuns: failed}
	return in
}

func TestReleaseOnThePage(t *testing.T) {
	const ok, recent, old = "2026-10-20T07:00:00Z", "2026-10-20T13:00:00Z", "2026-10-14T07:00:00Z"
	for _, c := range []struct {
		name string
		in   Input
		want []string
	}{
		{"newer", releaseInput("newer", "v0.2.0", ok, "", 0), []string{newerNote, newerLine}},
		{"newer, and checks fail for a week", releaseInput("newer", "v0.2.0", ok, old, 28), []string{newerNote, newerLine, stillFails}},
		{"current", releaseInput("current", "v0.1.0", ok, "", 0), []string{currentLine}},
		{"failed", releaseInput("failed", "v0.1.0", ok, recent, 3), []string{failedLine}},
		{"never answered", releaseInput("failed", "", "", recent, 3), []string{neverLine}},
		{"failing for 7 days", releaseInput("failed", "v0.1.0", ok, old, 28), []string{staleNote, failedLine}},
		{"one second under 7 days", releaseInput("failed", "v0.1.0", ok, "2026-10-14T07:00:01Z", 28), []string{failedLine}},
		{"own build", releaseInput("own_build", "", "", "", 0), []string{ownLine}},
		{"turned off", releaseInput("off", "", "", "", 0), []string{offLine}},
		{"never online", releaseInput("not_checked", "", "", "", 0), []string{notYetLine}},
		{"a status from before this check", releaseInput("", "", "", "", 0), nil},
		{"an unknown code", releaseInput("PLANTED<b>", "v0.2.0", ok, "", 0), nil},
		{"newer without a version of ours", releaseInput("newer", `v0.2.0"><script>PLANTED</script>`, ok, "", 0), nil},
		{"newer with another address", releaseInput("newer", "https://evil.example/PLANTED", ok, "", 0), nil},
		{"newer that is not newer", releaseInput("newer", "v0.1.0", ok, "", 0), nil},
		{"current, with a date nobody can read", releaseInput("current", "v0.1.0", "PLANTED", "", 0), nil},
	} {
		html := render(t, c.in)
		for _, text := range releaseTexts {
			wanted := false
			for _, w := range c.want {
				wanted = wanted || w == text
			}
			if strings.Contains(html, text) != wanted {
				t.Errorf("%s: %q shown %v, want %v", c.name, text, !wanted, wanted)
			}
		}
		if got := prepare(c.in).Release; c.want == nil && got != (releaseView{}) {
			t.Errorf("%s: the page says %+v, want nothing", c.name, got)
		}
		if strings.Contains(html, "PLANTED") {
			t.Errorf("%s: planted text reached the page", c.name)
		}
	}
}

// The colour and title of the page speak of the reader's own software only.
func TestANewerPatchSeerDoesNotChangeTheTitle(t *testing.T) {
	with := prepare(releaseInput("newer", "v0.2.0", "2026-10-20T07:00:00Z", "", 0))
	without := prepare(releaseInput("current", "v0.1.0", "2026-10-20T07:00:00Z", "", 0))
	if with.Level != without.Level || with.Title != without.Title || with.Sub != without.Sub || with.Health != without.Health {
		t.Errorf("%q %q %q against %q %q %q", with.Level, with.Title, with.Sub, without.Level, without.Title, without.Sub)
	}
}

// `patchseer report` rebuilds the page from status.json.
func TestReleaseIsReadFromTheStatusFile(t *testing.T) {
	var st statusFile
	if err := json.Unmarshal([]byte(`{"outcome":"ok","version":"v0.1.0","release":{"state":"newer","latest":"v0.2.0","checked_at":"2026-10-20T07:00:00Z","failed_runs":2,"failing_since":"2026-10-20T13:00:00Z"}}`), &st); err != nil {
		t.Fatal(err)
	}
	if got, want := st.scan().Release, (Release{State: "newer", Latest: "v0.2.0", CheckedAt: "2026-10-20T07:00:00Z", FailedRuns: 2, FailingSince: "2026-10-20T13:00:00Z"}); got != want {
		t.Errorf("%+v, want %+v", got, want)
	}
	st = statusFile{}
	if err := json.Unmarshal([]byte(`{"outcome":"ok"}`), &st); err != nil || st.scan().Release != (Release{}) {
		t.Errorf("%v %+v", err, st.scan().Release)
	}
}
