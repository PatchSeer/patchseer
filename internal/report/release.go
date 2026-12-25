package report

import (
	"html/template"
	"time"

	recs "github.com/patchseer/patchseer/internal/records"
)

// Release is status.json's release block: is a newer PatchSeer out?
type Release struct {
	State        string `json:"state"`
	Latest       string `json:"latest"`
	CheckedAt    string `json:"checked_at"`
	FailedRuns   int    `json:"failed_runs"`
	FailingSince string `json:"failing_since"`
}

// releaseView is what the page says about it: a note at the top, or none, and a line under Scanner health.
type releaseView struct {
	Latest, Have string       // a newer version, and this one: both set, or neither
	Link         template.URL // the newer version's own page
	FailingSince string       // set when no check has been answered for releaseSilent
	All          template.URL // the page of all versions, with FailingSince
	Line         string
}

const releaseSilent = 7 * 24 * time.Hour

// releaseNote checks the status file's words again, as any program running as the user can write it: a
// version is shown and linked only when it has our form and is newer than this one, and the address is ours.
func releaseNote(sc *Scan, now time.Time, loc *time.Location) (v releaseView) {
	if sc == nil {
		return v
	}
	r := sc.Release
	checked, dated := formatTime(r.CheckedAt, loc)
	switch r.State {
	case "newer":
		page, ok := recs.ReleasePage(r.Latest)
		if cmp, known := recs.CompareReleases(r.Latest, sc.Version); !ok || !known || cmp <= 0 {
			return v
		}
		v.Latest, v.Have, v.Link = r.Latest, sc.Version, template.URL(page)
		v.Line = "PatchSeer " + r.Latest + " is out, and this is " + sc.Version + "."
		if r.FailedRuns > 0 {
			v.Line += " The last check for a newer one failed."
		}
	case "current":
		if dated {
			v.Line = "No newer PatchSeer was out when last checked, " + checked + "."
		}
	case "failed":
		answer := "no answer yet"
		if dated {
			answer = "last answer: " + checked
		}
		v.Line = "Could not check whether a newer PatchSeer is out (" + answer + "). It tries again at the next scan."
		if since, ok := parseTime(r.FailingSince); ok && now.Sub(since) >= releaseSilent {
			v.FailingSince, _ = formatTime(r.FailingSince, loc)
			v.All = template.URL(recs.ReleasesPage)
		}
	case "own_build":
		v.Line = "This PatchSeer was built from its code, so it is not compared with the published versions."
	case "off":
		v.Line = "The check for a newer PatchSeer is turned off in settings.json."
	case "not_checked":
		v.Line = "Not checked yet whether a newer PatchSeer is out."
	}
	return v
}
