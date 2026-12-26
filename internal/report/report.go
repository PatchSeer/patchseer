// Package report writes the local scan page: one HTML file in the digest folder, with one small
// script (oldpage.go) and no font, image or other request. It is a view of the findings store, the pending news and the run
// history. Those files remain the record.
package report

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/patchseer/patchseer/internal/delivery"
	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/paths"
	"github.com/patchseer/patchseer/internal/sources"
	"github.com/patchseer/patchseer/internal/state"
	"github.com/patchseer/patchseer/internal/textsafe"
	"github.com/patchseer/patchseer/internal/translate"
)

// ReportName is the file in the digest folder, rewritten every run. Retention deletes only
// YYYY-MM-DD.md, so this file stays until the next run replaces it.
const ReportName = "report.html"

const recentRuns = 10

//go:embed report.html.tmpl
var templateFS embed.FS

var pageTmpl = sync.OnceValue(func() *template.Template {
	b, err := templateFS.ReadFile("report.html.tmpl")
	if err != nil {
		panic(err)
	}
	return template.Must(template.New("report.html.tmpl").Parse(string(b)))
})

var (
	codePattern    = regexp.MustCompile(`^[a-z_]{1,40}$`)
	namePattern    = regexp.MustCompile(`^[a-z][a-z0-9_]{0,40}$`)
	extraKey       = regexp.MustCompile(`^[a-z][a-z0-9_]{0,32}$`)
	extraString    = regexp.MustCompile(`^[A-Za-z0-9_.:/-]{1,40}$`)
	versionPattern = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$`)
	ackID          = regexp.MustCompile(`^[0-9a-f]{8}$`)
	numberPattern  = regexp.MustCompile(`^-?(?:0|[1-9]\d{0,14})(?:\.\d{1,6})?$`)
)

// knownRunKeys are the run-record fields this page already shows. A counter added later, under
// another name, is shown when the record carries it and left out when an older record does not.
var knownRunKeys = map[string]bool{
	"started_at": true, "finished_at": true, "outcome": true, "launched_by": true,
	"version": true, "failed_because": true, "peak_memory_mb": true, "go_peak_mb": true,
	"largest_body_mb": true, "sources_due": true, "sources_examined": true, "digest_written": true,
}

var whyText = map[string]string{
	findings.ReasonExploitedAffected:      "Attackers are already using this, and the installed version is affected.",
	findings.ReasonExploitedUnknown:       "Attackers are already using this. The installed version could not be compared, so check it.",
	findings.ReasonMalicious:              "It was flagged as malicious.",
	findings.ReasonAffected:               "The installed version is in the affected range. It is not on the known-exploited list.",
	findings.ReasonNotComparable:          "The advisory's version range could not be compared with what is installed.",
	findings.ReasonSingleVersions:         "The advisory lists single versions only, one or more of them older than yours on the same release line, so PatchSeer could not tell whether yours is affected.",
	findings.ReasonVersionUnknown:         "It is installed, and its version could not be read.",
	findings.ReasonRemovedFromStore:       "It was removed from the store.",
	findings.ReasonRemovedFromMarketplace: "It was removed from the Marketplace.",
	findings.ReasonProductNotice:          "The vendor posted a security notice. This is not a confirmed match to the installed version.",
}

// Scan is the last scan's status: counts and fixed codes, plus reader detail that is still
// untrusted (a state file is local, and any program running as the user can write it).
type Scan struct {
	StartedAt, FinishedAt                                string
	Outcome, LaunchedBy, Version                         string
	Window, WindowWanted                                 string // a scheduled run's window and the setting it ran under
	FailedBecause                                        []string
	PeakMB, GoPeakMB                                     float64
	HasSources                                           bool
	SourcesDue, SourcesExamined, SourcesFailed, NotTried int
	// SourcesNotDue were not due this run; NotDueFailing of them failed when last checked.
	// NotDueUnknown: the status came from a build that did not record NotDueFailing.
	SourcesNotDue, NotDueFailing int
	NotDueUnknown                bool
	// DecidingUnchecked of all sources decide findings and were not checked; the rest of the failed ones
	// only feed the news. DecidingKnown is false for a status from a build that did not tell them apart.
	DecidingUnchecked int
	DecidingKnown     bool
	// UnfinishedAreas had a check that did not work; NotCheckedHere are codes for what this PC never allows.
	UnfinishedAreas, NotCheckedHere []string
	// RecordsPending of the RecordsListed known-exploited records are not read yet, on a PC with a
	// program they could match.
	RecordsListed, RecordsPending int
	// DocsPending of the DocsListed Windows documents are not read yet.
	DocsListed, DocsPending                   int
	PopupUrgent, PopupWeekly, PopupNewVersion string // what became of the Windows pop-ups: status.json's codes
	Release                                   Release
	Areas                                     []string
	// ProgramsUnchecked of the installed programs are checked by no matcher (translate.Unchecked). ProgramsKnown
	// is false for a status from a build that did not count them: the page then claims nothing.
	ProgramsKnown                      bool
	ProgramsChecked, ProgramsUnchecked int
	WindowsChecked, BrowsersChecked    bool // the area was fully checked this run
	Readers                            []Reader
}

// Reader is one inventory reader's verdict.
type Reader struct {
	Name, Status, Detail string
	Unread               int // files present that it could not read
}

// Run is one row of runs.json. Extra holds counters this page does not know by name.
type Run struct {
	Unreadable      bool              `json:"-"`
	StartedAt       string            `json:"started_at"`
	FinishedAt      string            `json:"finished_at"`
	Outcome         string            `json:"outcome"`
	LaunchedBy      string            `json:"launched_by"`
	Version         string            `json:"version"`
	FailedBecause   []string          `json:"failed_because,omitempty"`
	PeakMemoryMB    float64           `json:"peak_memory_mb"`
	GoPeakMB        float64           `json:"go_peak_mb,omitempty"`
	LargestBodyMB   float64           `json:"largest_body_mb"`
	SourcesDue      int               `json:"sources_due"`
	SourcesExamined int               `json:"sources_examined"`
	DigestWritten   string            `json:"digest_written,omitempty"`
	Extra           map[string]string `json:"-"`
}

// Input is everything the page can say. StoreOK false means the findings list was unreadable,
// and the page must not say all clear. PendingOK false means the news list was unreadable.
type Input struct {
	Now              time.Time
	Loc              *time.Location
	Scan             *Scan
	StatusMissing    bool
	StatusUnreadable bool
	Store            findings.Store
	StoreOK          bool
	LastMatched      time.Time
	Pending          delivery.Pending
	PendingOK        bool
	Runs             []Run
	NewsFailing      []string // names of the news sources whose last check failed
	RunsNote         string
	// Inventory is inventory.json; InventoryOK false means it could not be read, and no update
	// command is shown. WingetIDs is the winget_id of each program in the user's translations.json,
	// by finding item key (spec §7.7, amended 2026-12-09).
	Inventory   []inventory.Item
	InventoryOK bool
	WingetIDs   map[string]string
	// UpdateURLs is each winget package's download page from the same file, by lower-case winget ID.
	UpdateURLs map[string]string
	// UncheckedPrograms are the display names of the programs no matcher can check: untrusted text.
	UncheckedPrograms []string
	// NextScan is the next scheduled slot; zero when not known.
	NextScan time.Time
	// SettingsProblem is what is wrong with settings.json, when that is why no scan can run.
	SettingsProblem string
	// Practice is a practice run's page: it shows no command that would act on the real state.
	Practice bool
}

type statusFile struct {
	StartedAt     string   `json:"started_at"`
	FinishedAt    string   `json:"finished_at"`
	Outcome       string   `json:"outcome"`
	LaunchedBy    string   `json:"launched_by"`
	Version       string   `json:"version"`
	FailedBecause []string `json:"failed_because"`
	PeakMemoryMB  float64  `json:"peak_memory_mb"`
	GoPeakMB      float64  `json:"go_peak_mb"`
	Window        string   `json:"window"`
	WindowWanted  string   `json:"window_wanted"`
	Sources       *struct {
		Due          int `json:"due"`
		NotAttempted int `json:"not_attempted"`
		Examined     int `json:"examined"`
		Failed       int `json:"failed"`
		NotDue       int `json:"not_due"`
		// Absent from a status written before 2026-12-23: unknown is not the same as none.
		NotDueFailing *int `json:"not_due_failing"`
		// Absent from a status written before the page told news sources from the others.
		DecidingUnchecked *int `json:"deciding_unchecked"`
	} `json:"sources"`
	Records *struct {
		Listed      int `json:"kev_listed"`
		Pending     int `json:"kev_pending"`
		DocsListed  int `json:"msrc_listed"`
		DocsPending int `json:"msrc_pending"`
	} `json:"records"`
	Popups *struct {
		Urgent     string `json:"urgent"`
		Weekly     string `json:"weekly"`
		NewVersion string `json:"new_version"`
	} `json:"popups"`
	Release      Release `json:"release"`
	Translations struct {
		Watched      int `json:"watched"`
		NeedsMapping int `json:"needs_mapping"`
		// Absent from a status written before 2026-12-25: its Watched counted these too.
		NewsOnly *int `json:"news_only"`
	} `json:"translations"`
	WatchAreas      map[string]string `json:"watch_areas"`
	UnfinishedAreas []string          `json:"unfinished_areas"`
	NotCheckedHere  []string          `json:"not_checked_here"`
	Readers         []struct {
		Reader string `json:"reader"`
		Status string `json:"status"`
		Detail string `json:"detail"`
		Unread int    `json:"unread"`
	} `json:"readers"`
}

func (st statusFile) scan() Scan {
	sc := Scan{
		StartedAt: st.StartedAt, FinishedAt: st.FinishedAt, Outcome: st.Outcome,
		LaunchedBy: st.LaunchedBy, Version: st.Version, FailedBecause: st.FailedBecause,
		PeakMB: st.PeakMemoryMB, GoPeakMB: st.GoPeakMB, Window: st.Window, WindowWanted: st.WindowWanted,
		Release: st.Release,
	}
	if st.Sources != nil {
		sc.HasSources = true
		sc.SourcesDue = st.Sources.Due
		sc.SourcesExamined = st.Sources.Examined
		sc.SourcesFailed = st.Sources.Failed
		sc.NotTried = st.Sources.NotAttempted
		sc.SourcesNotDue = st.Sources.NotDue
		if st.Sources.NotDueFailing != nil {
			sc.NotDueFailing = *st.Sources.NotDueFailing
		} else {
			sc.NotDueUnknown = st.Sources.NotDue > 0
		}
		if st.Sources.DecidingUnchecked != nil {
			sc.DecidingKnown, sc.DecidingUnchecked = true, *st.Sources.DecidingUnchecked
		}
	}
	if st.Records != nil && st.WatchAreas["programs"] == "not_fully_checked" {
		sc.RecordsListed, sc.RecordsPending = st.Records.Listed, st.Records.Pending
	}
	if st.Records != nil && st.Records.DocsListed > 0 && st.WatchAreas["windows"] == "not_fully_checked" { // 0: an older build did not count them
		sc.DocsListed, sc.DocsPending = st.Records.DocsListed, st.Records.DocsPending
	}
	for k, v := range st.WatchAreas {
		if v == "not_fully_checked" {
			sc.Areas = append(sc.Areas, k)
		}
	}
	if n := st.Translations.NewsOnly; n != nil {
		sc.ProgramsKnown = true
		sc.ProgramsChecked, sc.ProgramsUnchecked = st.Translations.Watched, st.Translations.NeedsMapping+*n
	}
	sc.WindowsChecked, sc.BrowsersChecked = st.WatchAreas["windows"] == "checked", st.WatchAreas["browsers"] == "checked"
	sort.Strings(sc.Areas)
	sc.UnfinishedAreas, sc.NotCheckedHere = st.UnfinishedAreas, st.NotCheckedHere
	if st.Popups != nil {
		sc.PopupUrgent, sc.PopupWeekly, sc.PopupNewVersion = st.Popups.Urgent, st.Popups.Weekly, st.Popups.NewVersion
	}
	for _, r := range st.Readers {
		sc.Readers = append(sc.Readers, Reader{Name: r.Reader, Status: r.Status, Detail: r.Detail, Unread: r.Unread})
	}
	return sc
}

// Load reads the state files. A missing file is an empty section. A file that cannot be read is
// said so, and is never treated as a clean scan.
// WingetIDs is the winget_id of each program in the list a run uses (translate.LoadMerged), keyed as
// findings key a program ("program:" + its key). An invalid own list leaves the shared entries: the run
// already fails loudly on it.
func WingetIDs(configDir string) map[string]string {
	entries, _ := translate.LoadMerged(filepath.Join(configDir, "translations.json"))
	ids := map[string]string{}
	for _, e := range entries {
		if e.WingetID != "" {
			ids["program:"+e.Key] = e.WingetID
		}
	}
	return ids
}

// LoadConfig fills what the page takes from the user's config folder. Call it after Load, which reads
// the inventory.
func (in *Input) LoadConfig(configDir string) {
	in.WingetIDs, in.UpdateURLs = WingetIDs(configDir), UpdateURLs(configDir)
	entries, _ := translate.LoadMerged(filepath.Join(configDir, "translations.json"))
	if in.InventoryOK {
		in.UncheckedPrograms = translate.Unchecked(in.Inventory, entries)
	}
}

func Load(stateDir string) Input {
	in := Input{StoreOK: true, PendingOK: true}
	var st statusFile
	found, err := state.ReadJSON(filepath.Join(stateDir, "status.json"), &st)
	switch {
	case err != nil:
		in.StatusUnreadable = true
	case !found:
		in.StatusMissing = true
	case strings.TrimSpace(st.Outcome) == "":
		in.StatusUnreadable = true
	default:
		sc := st.scan()
		in.Scan = &sc
	}
	var store findings.Store
	found, err = state.ReadJSON(filepath.Join(stateDir, "findings.json"), &store)
	if err != nil || (found && store == nil) {
		in.StoreOK = false
	} else {
		if store == nil {
			store = findings.Store{}
		}
		for k, r := range store {
			if r == nil {
				delete(store, k)
			}
		}
		in.Store = store
	}
	var del struct {
		LastMatched time.Time `json:"last_matched"`
	}
	if _, err := state.ReadJSON(filepath.Join(stateDir, "delivery.json"), &del); err == nil {
		in.LastMatched = del.LastMatched
	}
	var pend delivery.Pending
	if _, err := state.ReadJSON(filepath.Join(stateDir, "pending.json"), &pend); err != nil {
		in.PendingOK = false
	} else {
		in.Pending = pend
	}
	in.NewsFailing = newsFailing(stateDir)
	var inv []inventory.Item
	if found, err := state.ReadJSON(filepath.Join(stateDir, "inventory.json"), &inv); found && err == nil {
		in.Inventory, in.InventoryOK = inv, true
	}
	b, err := os.ReadFile(filepath.Join(stateDir, "runs.json"))
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		in.RunsNote = "Run history could not be read."
	default:
		runs, perr := ParseRuns(b)
		if perr != nil {
			in.RunsNote = "Run history could not be read."
		} else {
			in.Runs = runs
		}
	}
	return in
}

// ParseRuns reads runs.json. One record that is not an object is an unreadable row, so the rest
// of the history is still shown. The whole file is unreadable only when it is not a list.
func ParseRuns(b []byte) ([]Run, error) {
	var raws []json.RawMessage
	if err := json.Unmarshal(b, &raws); err != nil {
		return nil, err
	}
	out := make([]Run, len(raws))
	for i, el := range raws {
		var r Run
		if err := json.Unmarshal(el, &r); err != nil {
			out[i] = Run{Unreadable: true}
			continue
		}
		out[i] = r
	}
	return out, nil
}

// UnmarshalJSON keeps the known fields and any extra scalar counter whose name is a short code.
// A value that is not a short number, bool or token is dropped: the file is untrusted.
func (r *Run) UnmarshalJSON(b []byte) error {
	type plain Run
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	*r = Run(p)
	for k, v := range raw {
		if knownRunKeys[k] || !extraKey.MatchString(k) {
			continue
		}
		s, ok := extraScalar(v)
		if !ok {
			continue
		}
		if r.Extra == nil {
			r.Extra = map[string]string{}
		}
		r.Extra[k] = s
	}
	return nil
}

func extraScalar(v json.RawMessage) (string, bool) {
	s := strings.TrimSpace(string(v))
	switch s {
	case "true":
		return "yes", true
	case "false":
		return "no", true
	case "null", "":
		return "", false
	}
	if numberPattern.MatchString(s) {
		return s, true
	}
	if len(s) >= 2 && s[0] == '"' {
		var str string
		if err := json.Unmarshal(v, &str); err != nil {
			return "", false
		}
		if extraString.MatchString(str) {
			return str, true
		}
	}
	return "", false
}

// Render is the page. It does not read the disk.
func Render(in Input) ([]byte, error) {
	var buf bytes.Buffer
	if err := pageTmpl().ExecuteTemplate(&buf, "report", prepare(in)); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Write renders the page into the digest folder and returns its path. A file of that name that is not
// PatchSeer's is never written over (delivery.ErrNotOurs).
func Write(digestDir string, in Input) (string, error) {
	b, err := Render(in)
	if err != nil {
		return "", err
	}
	path := filepath.Join(digestDir, ReportName)
	if err := delivery.MayReplace(path); err != nil {
		return "", err
	}
	if err := state.WriteFile(path, b); err != nil {
		return "", err
	}
	return path, nil
}

type card struct {
	Kind, Badge, Product, Version, Advisory, Wrong, Why, Fix, FixedVersion, FixExtra, Ack, Note string
	Links                                                                                       []linkView
	Hidden, Stale                                                                               bool
	Steps                                                                                       []fixStep
	StepsNote                                                                                   string
	StepsMore                                                                                   int
	CmdNotes                                                                                    []string
	Lead                                                                                        *lead
	NoFix                                                                                       bool // affected, and no fixed version is listed
	AsideVerb, AsideCommand, AsideNote, Returned                                                string
	rec                                                                                         *findings.Record // set with AsideVerb
}

type linkView struct {
	Href template.URL
	Text string
}

type newsItem struct {
	Title, Meta string
	Href        template.URL
	HasLink     bool
}

type runRow struct {
	When, Outcome, By, Sources, Peak, Failed, Level string
	Extra                                           []string
}

type view struct {
	Level, Title, Sub, When, Health, StoreNote           string
	WindowNote, PopupNote, UrgentNote                    string
	Release                                              releaseView
	NotCheckedLabel, NotChecked                          string // the programs no matcher can check
	CommandsNote                                         string
	NextScanNote, NextScanCommand                        string
	FixNowLead, FixSoonLead, WatchingLead, WatchingLabel string
	FixNow, Acked                                        []card
	FixSoon, Aside, Watching                             []fixGroup
	AsideLabel, AsideNote, AckedNote                     string
	FixSoonGrouped, WatchingGrouped                      string
	ChangesLead                                          string
	New, Resolved                                        []string
	NewsNote                                             string
	Mentions, Stories, Notices                           []newsItem
	HealthHint, ResetNote, VersionLine, RunsNote         string
	Areas, Readers                                       []string
	ExtraHeaders                                         []string
	RunRows                                              []runRow
	Generated                                            string
	Policy                                               template.HTMLAttr
	Old                                                  *oldView
}

func prepare(in Input) view {
	loc := in.Loc
	if loc == nil {
		loc = time.Local
	}
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	v := view{
		Policy: template.HTMLAttr(`content="` + pagePolicy + `"`), Old: oldPage(in, now, loc),
		When: whenLine(in, loc), Health: healthLine(in), Generated: now.In(loc).Format("2006-01-02 15:04"),
		FixNowLead: "Nothing known-exploited is confirmed to affect you, apart from anything you acknowledged.", FixSoonLead: "Nothing else needs an update soon.",
		WatchingLead: "Nothing lower-priority is being watched.", WatchingLabel: "Watching (0)",
	}
	if in.LastMatched.IsZero() { // no scan has compared anything yet: an empty section is not good news
		v.FixNowLead, v.FixSoonLead, v.WatchingLead = notMatchedYet, notMatchedYet, notMatchedYet
	}
	if sc := in.Scan; sc != nil && sc.LaunchedBy == "schedule" && sc.Window == "visible" && sc.WindowWanted == "hidden" {
		v.WindowNote = "The last scheduled scan showed a window, although settings.json asks for it hidden."
	}
	v.PopupNote = popupNote(in.Scan)
	if in.Scan != nil && slices.Contains(in.Scan.FailedBecause, "urgent_not_written") {
		v.UrgentNote = "Your digest folder holds a file named URGENT.md that PatchSeer did not write, so it was left alone. Move or rename it, or choose another digest_folder in settings.json. Until then every scan counts as failed."
	}
	v.Release = releaseNote(in.Scan, now, loc)
	if in.Scan != nil && versionPattern.MatchString(in.Scan.Version) {
		v.VersionLine = "Scanner build " + in.Scan.Version + "."
	}
	if hasCode(in.Scan, "findings_unreadable") {
		v.ResetNote = "The findings list was unreadable and was reset this scan."
	}
	for _, code := range areaCodes(in.Scan) {
		if line, ok := areaLine(code); ok {
			v.Areas = append(v.Areas, line)
		}
	}
	if in.Scan != nil {
		for _, r := range in.Scan.Readers {
			if line, ok := readerLine(r); ok {
				v.Readers = append(v.Readers, line)
			}
		}
	}
	fillRuns(&v, in, loc)
	fillNews(&v, in, loc)

	var fixNow, soon, aside, acked, watching []*findings.Record
	var fresh, resolved []*findings.Record
	if !in.StoreOK {
		v.StoreNote = "The findings list could not be read, so this page cannot say what needs fixing."
		v.FixNowLead = "Not shown, because the findings list could not be read."
		v.FixSoonLead = "Not shown, because the findings list could not be read."
		v.WatchingLead = "Not shown, because the findings list could not be read."
		v.WatchingLabel = "Watching"
	} else {
		matched := matchedThisScan(in)
		cur, prev := matchTimes(in)
		for _, r := range records(in.Store) {
			if r == nil {
				continue
			}
			switch sectionOf(r, cur, prev, now) {
			case inFixNow:
				fixNow = append(fixNow, r)
			case inAcked:
				acked = append(acked, r)
			case inAside:
				aside = append(aside, r)
			case inFixSoon:
				soon = append(soon, r)
			case inWatching:
				watching = append(watching, r)
			}
			if matched && r.FirstSeen.Equal(in.LastMatched) {
				fresh = append(fresh, r)
			}
			if matched && r.Urgent != nil && !r.Urgent.ResolvedAt.IsZero() && r.Urgent.ResolvedAt.Equal(in.LastMatched) {
				resolved = append(resolved, r)
			}
		}
		sortRecords(fixNow)
		sortRecords(soon)
		sortRecords(aside)
		sortRecords(watching)
		sort.SliceStable(acked, func(i, j int) bool {
			return acked[i].Urgent.AckedAt.After(acked[j].Urgent.AckedAt)
		})
		fx := fixInputsOf(in)
		fx.cur = cur
		setVerb, backVerb := verbSetAside, verbBringBack
		if in.Practice {
			setVerb, backVerb = "", ""
		}
		v.FixNow = withBack(withAside(cardsOpenNote(fixNow, cur, fx), fixNow, "", now, loc), fixNow, now, loc)
		v.FixSoon = groupCards(withAside(cards(soon, "soon", cur, true, fx), soon, setVerb, now, loc))
		v.Aside = groupCards(withAside(cards(aside, "aside", cur, true, fx), aside, backVerb, now, loc))
		v.AsideLabel, v.AsideNote = fmt.Sprintf("Set aside (%d)", len(aside)), asideNote
		v.FixSoonGrouped = groupedLine(len(soon), len(v.FixSoon))
		v.Acked, v.AckedNote = withAcked(cards(acked, "acked", cur, false, fx), acked, loc), ackedNote
		v.Watching = groupCards(cards(watching, "watch", cur, false, fx))
		v.WatchingGrouped = groupedLine(len(watching), len(v.Watching))
		switch {
		case !in.InventoryOK:
			v.CommandsNote = "Update commands are not shown: the list of installed software could not be read."
		case !inventoryComplete(in):
			v.CommandsNote = "Update commands are not shown: the last scan did not read all of the installed software."
		}
		v.WatchingLabel = fmt.Sprintf("Watching (%d)", len(watching))
		v.New = changeLines(fresh)
		v.Resolved = changeLines(resolved)
	}
	if len(v.FixNow)+len(soon) > 0 && in.SettingsProblem == "" {
		v.NextScanNote, v.NextScanCommand = nextScan(in, loc)
	}
	v.Title, v.Level = titleLevel(in, len(v.FixNow), len(soon))
	v.Sub = strings.TrimSpace(subLine(in, v.Title, v.Level, len(v.FixNow), len(soon), len(watching), len(v.Acked)) + " " + asideLine(len(aside)))
	if v.Level == "clear" {
		v.Sub = strings.TrimSpace(strings.Join([]string{v.Sub, notHereLine(in.Scan), newsLine(in)}, " "))
	}
	fillUnchecked(&v, in)
	if strings.HasPrefix(v.Title, incompletePrefix) {
		v.Sub = strings.TrimSpace(incompleteSub(in.Scan) + " " + asideLine(len(aside)))
	}
	if in.SettingsProblem != "" {
		v.Sub = settingsLine(in.SettingsProblem)
	}
	if in.Practice {
		for i := range v.FixNow {
			v.FixNow[i].Ack = ""
		}
	}
	v.ChangesLead = changesLead(in, len(v.New), len(v.Resolved))
	return v
}

// groupedLine says, under a section's lead, that its cards are fewer than its findings.
func groupedLine(n, cards int) string {
	if cards >= n {
		return ""
	}
	noun := "cards"
	if cards == 1 {
		noun = "card"
	}
	return fmt.Sprintf("%d findings, grouped by fix into %d %s.", n, cards, noun)
}

func titleLevel(in Input, now, soon int) (string, string) {
	switch {
	case in.SettingsProblem != "":
		return "Scans have stopped", "attention"
	case in.StoreOK && now > 0:
		return "Urgent", "urgent"
	case in.StoreOK && soon > 0:
		return attentionTitle(soon), "attention"
	case in.StatusMissing:
		return "No scan recorded", "unknown"
	case in.StatusUnreadable || in.Scan == nil:
		return "Scan status could not be read", "unknown"
	case !in.StoreOK:
		return "Findings could not be read", "attention"
	case in.Scan.Outcome != "ok":
		return "Last scan needs a look", "attention"
	case halvedReaders(in.Scan) > 0:
		return incompletePrefix + countNoun(halvedReaders(in.Scan), "list", "lists") + " of installed software came back much shorter than last time", "attention"
	case sourcesIncomplete(in.Scan) || in.Scan.RecordsPending > 0 || in.Scan.DocsPending > 0 || len(in.Scan.UnfinishedAreas) > 0:
		return incompleteTitle(in.Scan), "attention"
	case in.Scan.ProgramsUnchecked > 0 || len(unreadLines(in.Scan)) > 0:
		return checkedTitle, "clear"
	default:
		return "All clear", "clear"
	}
}

// incompletePrefix starts the banner title of a scan that leaves something unchecked: a source whose
// last check failed or was not made, or known-exploited records not read yet. "All clear" is for a
// scan that leaves nothing, and found nothing.
const incompletePrefix = "Scan incomplete: "

// sourceTotals counts every source this scan is responsible for, and those whose last check worked. A
// source not due this run counts by its last check: it was checked within its own fetch interval.
func sourceTotals(sc *Scan) (checked, total int) {
	return sc.SourcesExamined + sc.SourcesNotDue - sc.NotDueFailing, sc.SourcesDue + sc.NotTried + sc.SourcesNotDue
}

// sourcesIncomplete reports whether an ok scan leaves a source unchecked that decides findings. A news
// source that failed is said in one quiet line instead (newsLine; 2026-12-23). A scan that
// recorded no source counts, or has no source checked, is incomplete: it cannot show that anything was.
func sourcesIncomplete(sc *Scan) bool {
	if sc == nil || !sc.HasSources || sc.NotDueUnknown {
		return true
	}
	checked, total := sourceTotals(sc)
	if sc.DecidingKnown {
		return checked <= 0 || sc.DecidingUnchecked > 0
	}
	return checked <= 0 || checked < total ||
		sc.SourcesFailed > 0 || sc.NotTried > 0 || sc.NotDueFailing > 0
}

func incompleteTitle(sc *Scan) string {
	if !sc.HasSources {
		return incompletePrefix + "source counts not recorded"
	}
	checked, total := sourceTotals(sc)
	switch {
	case sc.NotDueUnknown:
		return incompletePrefix + countNoun(sc.SourcesNotDue, "source not accounted for", "sources not accounted for")
	case sourcesIncomplete(sc):
	case sc.RecordsPending > 0:
		return incompletePrefix + recordsRead(sc) + " read"
	case sc.DocsPending > 0:
		return incompletePrefix + docsRead(sc) + " read"
	default:
		return incompletePrefix + countNoun(len(sc.UnfinishedAreas), "area not fully checked", "areas not fully checked")
	}
	return fmt.Sprintf("%s%d of %d sources checked", incompletePrefix, checked, total)
}

func recordsRead(sc *Scan) string {
	return fmt.Sprintf("%d of %d known-exploited records", max(0, sc.RecordsListed-sc.RecordsPending), sc.RecordsListed)
}

func docsRead(sc *Scan) string {
	return thousands(max(0, sc.DocsListed-sc.DocsPending)) + " of " + thousands(sc.DocsListed) + " Windows documents"
}

// thousands is n with a comma every three digits.
func thousands(n int) string {
	if n < 1000 {
		return strconv.Itoa(n)
	}
	return thousands(n/1000) + fmt.Sprintf(",%03d", n%1000)
}

func stillFailing(n int) string {
	return countNoun(n, "source failed at its last check and was not due again yet", "sources failed at their last check and were not due again yet")
}

// incompleteSub says in plain words why the page is not an all-clear.
func incompleteSub(sc *Scan) string {
	if !sc.HasSources {
		return "The scan did not record how many sources it checked, so this result is not complete. Do not read it as safe."
	}
	var b strings.Builder
	if checked, _ := sourceTotals(sc); checked <= 0 {
		b.WriteString("No source was checked, so this result is not complete.")
	} else {
		b.WriteString("This result is not complete, so do not read it as safe.")
	}
	if sc.SourcesFailed > 0 {
		fmt.Fprintf(&b, " %s.", countNoun(sc.SourcesFailed, "source failed", "sources failed"))
	}
	if sc.NotTried > 0 {
		fmt.Fprintf(&b, " %s.", countNoun(sc.NotTried, "due source was not attempted", "due sources were not attempted"))
	}
	if sc.NotDueFailing > 0 {
		fmt.Fprintf(&b, " %s.", stillFailing(sc.NotDueFailing))
	}
	if sc.NotDueUnknown {
		b.WriteString(" An older PatchSeer recorded this scan, without saying how the sources that were not due did when last checked. The next scan will say.")
	}
	var waiting []string
	if sc.RecordsPending > 0 {
		waiting = append(waiting, recordsRead(sc))
	}
	if sc.DocsPending > 0 {
		waiting = append(waiting, docsRead(sc))
	}
	if len(waiting) > 0 {
		fmt.Fprintf(&b, " %s read so far. Each scan reads more of them.", strings.Join(waiting, " and "))
	}
	return b.String()
}

// newsFailing names the news sources whose last check failed, in the list's order. Without the health
// file it names none, and the page only counts them.
func newsFailing(stateDir string) (names []string) {
	list, err := sources.Load()
	if err != nil {
		return nil
	}
	health, err := sources.Store{Dir: filepath.Join(stateDir, "sources")}.Load()
	if err != nil {
		return nil
	}
	for _, s := range list {
		if h, ok := health[s.ID]; ok && !s.Decides() && !h.LastAttempt.IsZero() && !h.State.Examined() {
			names = append(names, s.Name)
		}
	}
	return names
}

// newsLine says, on a page that is all clear, which news could not be read.
func newsLine(in Input) string {
	sc := in.Scan
	if sc == nil || !sc.DecidingKnown {
		return ""
	}
	n := sc.SourcesFailed + sc.NotTried + sc.NotDueFailing - sc.DecidingUnchecked
	if n <= 0 {
		return ""
	}
	names := ""
	if k := len(in.NewsFailing); k > 0 {
		names = strings.Join(in.NewsFailing[:min(3, k)], ", ")
		if k > 3 {
			names += fmt.Sprintf(" and %d more", k-3)
		}
		names = " (" + names + ")"
	}
	who := "It does"
	if n > 1 {
		who = "They do"
	}
	return countNoun(n, "news source", "news sources") + " could not be read" + names + ". " + who + " not decide what needs fixing."
}

// notHere are the plain words for what a PC never lets PatchSeer check (match.Lasting).
var notHere = map[string]string{
	"browser_channel_not_stable": "a browser on a Beta or other special channel",
	"mcp_project_unread":         "the AI tool settings of a project that could not be opened",
	"project_root_missing":       "a project folder in settings.json that is not there",
	"version_line_unknown":       "a program whose version line is not known",
}

func notHereLine(sc *Scan) string {
	if sc == nil {
		return ""
	}
	var parts []string
	for _, code := range sc.NotCheckedHere {
		words, ok := notHere[code]
		if !ok {
			words = "something a newer PatchSeer knows"
		}
		if !slices.Contains(parts, words) {
			parts = append(parts, words)
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return "Not checked on this PC: " + strings.Join(parts, "; ") + "."
}

func attentionTitle(n int) string {
	if n == 1 {
		return "1 thing needs attention"
	}
	return fmt.Sprintf("%d things need attention", n)
}

func subLine(in Input, title, level string, now, soon, watching, acked int) string {
	switch level {
	case "urgent":
		return countsLine(now, soon)
	case "clear":
		s := "Nothing to fix now or soon."
		if title == checkedTitle {
			s = checkedLine(in)
		}
		if watching > 0 {
			s += " " + countNoun(watching, "item being watched", "items being watched") + "."
		}
		if acked > 0 {
			s += " " + countNoun(acked, "acknowledged item is still installed", "acknowledged items are still installed") + "."
		}
		return s
	default:
		if watching > 0 && (strings.Contains(title, "need attention") || strings.Contains(title, "needs attention")) {
			return countNoun(watching, "item being watched", "items being watched") + "."
		}
		return ""
	}
}

func countsLine(now, soon int) string {
	var parts []string
	if now > 0 {
		parts = append(parts, countNoun(now, "to fix now", "to fix now"))
	}
	if soon > 0 {
		parts = append(parts, countNoun(soon, "to fix soon", "to fix soon"))
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, ", ") + "."
}

func countNoun(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func changesLead(in Input, nNew, nRes int) string {
	if in.StatusMissing || in.StatusUnreadable {
		return "Nothing to compare until a scan has been recorded."
	}
	if in.Scan != nil && in.Scan.Outcome == "offline" {
		return "The last scan was offline, so it did not update findings."
	}
	if in.Scan != nil && in.Scan.Outcome == "interrupted_by_sleep" {
		return "The last scan was interrupted by sleep, so it did not update findings."
	}
	if !in.StoreOK {
		return "What changed could not be read."
	}
	if !matchedThisScan(in) {
		return "This scan did not update findings."
	}
	if nNew == 0 && nRes == 0 {
		return "Nothing new since the last completed scan. No urgent item was resolved."
	}
	return "Since the last completed scan:"
}

func matchedThisScan(in Input) bool {
	if in.StatusMissing || in.StatusUnreadable || in.Scan == nil || !in.StoreOK {
		return false
	}
	switch in.Scan.Outcome {
	case "ok", "failed":
	default:
		return false
	}
	if in.LastMatched.IsZero() {
		return false
	}
	start, ok := parseTime(in.Scan.StartedAt)
	if !ok {
		return false
	}
	return !in.LastMatched.Before(start)
}

func scanIncomplete(in Input) bool {
	if in.Scan == nil {
		return false
	}
	switch in.Scan.Outcome {
	case "failed", "offline", "interrupted_by_sleep":
		return true
	default:
		return false
	}
}

func whenLine(in Input, loc *time.Location) string {
	if in.StatusMissing {
		return "Last scan: none recorded."
	}
	if in.StatusUnreadable || in.Scan == nil {
		return "Last scan: the status file could not be read."
	}
	for _, s := range []string{in.Scan.FinishedAt, in.Scan.StartedAt} {
		if t, ok := formatTime(s, loc); ok {
			line := "Last scan: " + t
			switch in.Scan.LaunchedBy {
			case "schedule":
				line += ", scheduled"
			case "hand":
				line += ", by hand"
			}
			return line + "."
		}
	}
	return "Last scan: time unreadable."
}

func healthLine(in Input) string {
	if in.StatusMissing {
		return "Scan health: no scan recorded."
	}
	if in.StatusUnreadable || in.Scan == nil {
		return "Scan health: the status file could not be read."
	}
	sc := in.Scan
	switch sc.Outcome {
	case "offline":
		return "Scan health: offline. Nothing was fetched."
	case "interrupted_by_sleep":
		return "Scan health: interrupted by sleep. It will run again."
	case "failed":
		codes := validCodes(sc.FailedBecause)
		switch {
		case len(codes) > 0:
			return "Scan health: failed (" + strings.Join(codes, ", ") + ")."
		case len(sc.FailedBecause) > 0:
			return "Scan health: failed (cause not in code form)."
		default:
			return "Scan health: failed."
		}
	case "ok":
		return okHealth(sc)
	default:
		return "Scan health: the outcome was not a known code."
	}
}

func okHealth(sc *Scan) string {
	var b strings.Builder
	b.WriteString("Scan health: ok.")
	if sc.HasSources {
		due := sc.SourcesDue + sc.NotTried
		if due == 0 && sc.SourcesExamined == 0 {
			b.WriteString(" No sources were due.")
		} else {
			fmt.Fprintf(&b, " %d of %d sources examined.", sc.SourcesExamined, due)
		}
		if sc.SourcesFailed > 0 {
			fmt.Fprintf(&b, " %s.", countNoun(sc.SourcesFailed, "source failed", "sources failed"))
		}
		if sc.NotTried > 0 {
			fmt.Fprintf(&b, " %s.", countNoun(sc.NotTried, "due source was not attempted", "due sources were not attempted"))
		}
		if sc.NotDueFailing > 0 {
			fmt.Fprintf(&b, " %s.", stillFailing(sc.NotDueFailing))
		}
	}
	if n := len(areaCodes(sc)); n > 0 {
		fmt.Fprintf(&b, " %s.", countNoun(n, "area not fully checked", "areas not fully checked"))
	}
	return b.String()
}

func records(s findings.Store) []*findings.Record {
	out := make([]*findings.Record, 0, len(s))
	for _, r := range s {
		if r != nil {
			out = append(out, r)
		}
	}
	return out
}

func maxLastSeen(s findings.Store) time.Time {
	var max time.Time
	for _, r := range s {
		if r != nil && r.LastSeen.After(max) {
			max = r.LastSeen
		}
	}
	return max
}

// lastSeenBefore is the newest last-seen time older than cur: the match before the current one.
func lastSeenBefore(s findings.Store, cur time.Time) time.Time {
	var max time.Time
	for _, r := range s {
		if r != nil && r.LastSeen.Before(cur) && r.LastSeen.After(max) {
			max = r.LastSeen
		}
	}
	return max
}

func sortRecords(list []*findings.Record) {
	sort.SliceStable(list, func(i, j int) bool {
		a, b := list[i], list[j]
		ae, be := a.EPSS, b.EPSS
		switch {
		case ae != nil && be != nil && *ae != *be:
			return *ae > *be
		case (ae == nil) != (be == nil):
			return be == nil
		}
		ap, _ := oneLine(a.Product)
		bp, _ := oneLine(b.Product)
		if ap != bp {
			return ap < bp
		}
		return a.Advisory < b.Advisory
	})
}

// fixInputs is what update commands are built from: nothing when the inventory was not read.
type fixInputs struct {
	inv  []inventory.Item
	ids  map[string]string
	urls map[string]string
	now  time.Time
	loc  *time.Location
	cur  time.Time // the match the page shows; a finding not seen in it is not confirmed
	ok   bool
}

func fixInputsOf(in Input) fixInputs {
	fx := fixInputs{inv: in.Inventory, ids: in.WingetIDs, urls: in.UpdateURLs, now: in.Now, loc: in.Loc, ok: in.InventoryOK && inventoryComplete(in)}
	if fx.now.IsZero() {
		fx.now = time.Now()
	}
	if fx.loc == nil {
		fx.loc = time.Local
	}
	return fx
}

// inventoryComplete says the last scan read all of the installed software: a reader that failed, fell
// below its floor or halved may have dropped copies, and a card listing only some of them would read
// as the whole fix (review 2026-12-09; spec 7.7: an incomplete scan is never all clear). With no
// scan status it cannot be told, so it is not complete.
func inventoryComplete(in Input) bool {
	if in.Scan == nil {
		return false
	}
	for _, r := range in.Scan.Readers {
		switch r.Status {
		case "failed", "below_floor", "dropped_by_half":
			return false
		}
	}
	return true
}

func cards(list []*findings.Record, kind string, cur time.Time, markStale bool, fx fixInputs) []card {
	out := make([]card, 0, len(list))
	for _, r := range list {
		seen := !cur.IsZero() && r.LastSeen.Equal(cur)
		out = append(out, makeCard(r, kind, markStale && !seen, fx))
	}
	return out
}

func makeCard(r *findings.Record, kind string, stale bool, fx fixInputs) card {
	product, hp := oneLine(r.Product)
	if product == "" {
		product = "Unnamed program"
	}
	ver, hv := oneLine(r.Installed)
	if ver == "" {
		ver = "version unknown"
	}
	adv, ha := oneLine(r.Advisory)
	wrong, hw := oneLine(r.What)
	if wrong == "" {
		wrong = "The advisory applies to the installed version."
	}
	why, hy := whyFor(r)
	fixed, extra, only, hf := fixParts(r)
	c := card{
		Kind: kind, Badge: badgeFor(r, stale), Product: product, Version: ver, Advisory: adv,
		Wrong: wrong, Why: why, Fix: only, FixedVersion: fixed, FixExtra: extra, Stale: stale,
		Links: cardLinks(r), Hidden: hp || hv || ha || hw || hy || hf,
	}
	if kind == "now" && r.Urgent != nil {
		c.Ack = ackCommand(r.Urgent.ID)
	}
	if fx.ok {
		fp := fixFor(r, fx.inv, fx.ids)
		c.Steps, c.StepsNote, c.StepsMore, c.NoFix = fp.Steps, fp.Note, fp.More, fp.NoFix
		if c.NoFix {
			c.Lead = noFixLead(r, c.Steps)
		} else if !stale && (fx.cur.IsZero() || r.LastSeen.Equal(fx.cur)) { // one not confirmed again may already be fixed
			c.Lead = stuckFor(r, c.Steps, fx.urls, fx.now, fx.loc)
		}
		c.CmdNotes = cmdNotes(c.Steps, c.Lead)
	}
	if stale {
		c.Note = "This scan did not confirm it again."
	}
	return c
}

func cardsOpenNote(list []*findings.Record, cur time.Time, fx fixInputs) []card {
	out := make([]card, 0, len(list))
	for _, r := range list {
		c := makeCard(r, "now", false, fx)
		if !cur.IsZero() && !r.LastSeen.Equal(cur) {
			c.Note = "This scan did not confirm it again. It stays open."
		}
		out = append(out, c)
	}
	return out
}

func badgeFor(r *findings.Record, stale bool) string {
	if stale {
		return "Not rechecked"
	}
	if r.NoPatch && r.Reason == findings.ReasonAffected {
		return "No patch yet"
	}
	switch r.Reason {
	case findings.ReasonExploitedAffected, findings.ReasonExploitedUnknown:
		return "Known exploited"
	case findings.ReasonMalicious:
		return "Malicious"
	case findings.ReasonAffected:
		return "Affects you"
	case findings.ReasonSingleVersions:
		return "Check advisory"
	case findings.ReasonProductNotice:
		return "Notice"
	case findings.ReasonRemovedFromStore, findings.ReasonRemovedFromMarketplace:
		return "Removed"
	default:
		return "Check version"
	}
}

func whyFor(r *findings.Record) (string, bool) {
	if r.NoPatch && r.Reason == findings.ReasonAffected {
		return "Microsoft lists your version of Windows as affected. It is not on the known-exploited list." + epssWords(r.EPSS), false
	}
	if w, ok := whyText[r.Reason]; ok {
		return w + epssWords(r.EPSS), false
	}
	tail := epssWords(r.EPSS)
	if r.Reason == "" {
		return "The scanner did not record a reason." + tail, false
	}
	if codePattern.MatchString(r.Reason) {
		return "Recorded reason: " + strings.ReplaceAll(r.Reason, "_", " ") + "." + tail, false
	}
	_, hidden := oneLine(r.Reason)
	return "The recorded reason was not a known code." + tail, hidden
}

func epssWords(p *float64) string {
	if p == nil || math.IsNaN(*p) || math.IsInf(*p, 0) || *p < 0 || *p > 1 {
		return ""
	}
	pct := *p * 100
	var s string
	if pct >= 10 || pct == math.Trunc(pct) {
		s = fmt.Sprintf("%.0f%%", pct)
	} else {
		s = fmt.Sprintf("%.1f%%", pct)
	}
	return " Chance of exploitation in the next 30 days: " + s + " (EPSS)."
}

func fixParts(r *findings.Record) (fixed, extra, only string, hidden bool) {
	f, h1 := oneLine(r.Fixed)
	do, h2 := oneLine(r.Do)
	hidden = h1 || h2
	switch {
	case f != "" && do != "" && strings.Contains(do, f):
		return "", "", do, hidden
	case f != "" && do != "":
		return f, do, "", hidden
	case f != "":
		return f, "", "", hidden
	case do != "":
		return "", "", do, hidden
	default:
		return "", "", "No exact fix is listed. Read the advisory.", hidden
	}
}

func cardLinks(r *findings.Record) []linkView {
	adv, _ := oneLine(r.Advisory)
	var out []linkView
	seen := map[string]bool{}
	for _, raw := range r.Links {
		wrapped, ok := textsafe.Link(raw)
		if !ok {
			continue
		}
		u := strings.TrimSuffix(strings.TrimPrefix(wrapped, "<"), ">")
		if seen[u] {
			continue
		}
		seen[u] = true
		text := u
		if p, err := url.Parse(u); err == nil && p.Hostname() != "" {
			text = p.Hostname()
		}
		if adv != "" && strings.Contains(u, adv) {
			text = adv
		}
		out = append(out, linkView{Href: template.URL(u), Text: text})
	}
	return out
}

func ackCommand(id string) string {
	if ackID.MatchString(id) {
		return paths.ExeCommand + " ack " + id
	}
	return ""
}

func changeLines(list []*findings.Record) []string {
	sortRecords(list)
	out := make([]string, 0, len(list))
	for _, r := range list {
		label, hidden := itemLabel(r)
		if hidden {
			label += " (hidden text removed)"
		}
		out = append(out, label)
	}
	return out
}

func itemLabel(r *findings.Record) (string, bool) {
	product, hp := oneLine(r.Product)
	ver, hv := oneLine(r.Installed)
	adv, ha := oneLine(r.Advisory)
	var s string
	switch {
	case product != "" && ver != "":
		s = product + " " + ver
	case product != "":
		s = product
	default:
		s = "Unnamed program"
	}
	if adv != "" {
		s += ", " + adv
	}
	return s, hp || hv || ha
}

func oneLine(s string) (string, bool) {
	c, hidden := textsafe.Clean(s)
	return strings.Join(strings.Fields(c), " "), hidden
}

func fillNews(v *view, in Input, loc *time.Location) {
	if hasCode(in.Scan, "pending_unreadable") || !in.PendingOK {
		v.NewsNote = "Security news could not be read."
		return
	}
	seen := map[string]bool{}
	for _, it := range in.Pending.Items {
		if it.Role == "notice" || len(it.Mentions) == 0 {
			continue
		}
		item := newsFrom(it, loc, true)
		if seen[item.Title] {
			continue
		}
		seen[item.Title] = true
		v.Mentions = append(v.Mentions, item)
	}
	for _, st := range delivery.TopStories(in.Pending.Items, 5) {
		title, hidden := oneLine(st.Title)
		if title == "" {
			title = "Untitled story"
		}
		if hidden {
			title += " (hidden text removed)"
		}
		if seen[title] {
			continue
		}
		var outlets []string
		for _, o := range st.Outlets {
			if c, _ := oneLine(o); c != "" {
				outlets = append(outlets, c)
			}
		}
		meta := strings.Join(outlets, ", ")
		if !st.Newest.IsZero() {
			if meta != "" {
				meta += " | "
			}
			meta += st.Newest.In(loc).Format("2006-01-02")
		}
		item := newsItem{Title: title, Meta: meta}
		for _, raw := range st.Links {
			if href, text, ok := safeLink(raw, ""); ok {
				item.HasLink, item.Href = true, href
				if text != "" && item.Meta == "" {
					item.Meta = text
				}
				break
			}
		}
		v.Stories = append(v.Stories, item)
	}
	for _, it := range in.Pending.Items {
		if it.Role != "notice" {
			continue
		}
		v.Notices = append(v.Notices, newsFrom(it, loc, false))
	}
	if len(v.Mentions)+len(v.Stories)+len(v.Notices) == 0 {
		v.NewsNote = "No new security news since the last digest."
	}
}

func newsFrom(it delivery.PendingItem, loc *time.Location, withMentions bool) newsItem {
	title, hidden := oneLine(it.Title)
	if title == "" {
		var h2 bool
		title, h2 = oneLine(it.ID)
		hidden = hidden || h2
	}
	if title == "" {
		title = "Untitled item"
	}
	outlet, ho := oneLine(it.Outlet)
	if outlet == "" {
		outlet, _ = oneLine(it.SourceName)
	}
	if outlet == "" {
		outlet = "Unknown outlet"
	}
	hidden = hidden || ho
	day := "undated"
	if it.Dated && !it.Published.IsZero() {
		day = it.Published.In(loc).Format("2006-01-02")
	}
	meta := outlet + " | " + day
	if withMentions {
		var ms []string
		for _, m := range it.Mentions {
			c, h := oneLine(m)
			hidden = hidden || h
			if c != "" {
				ms = append(ms, c)
			}
		}
		if len(ms) > 0 {
			meta += " | mentions " + strings.Join(ms, ", ")
		}
	}
	if hidden {
		title += " (hidden text removed)"
	}
	item := newsItem{Title: title, Meta: meta}
	if href, _, ok := safeLink(it.Link, ""); ok {
		item.HasLink = true
		item.Href = href
	}
	return item
}

func safeLink(raw, advisory string) (template.URL, string, bool) {
	wrapped, ok := textsafe.Link(raw)
	if !ok {
		return "", "", false
	}
	u := strings.TrimSuffix(strings.TrimPrefix(wrapped, "<"), ">")
	text := u
	if p, err := url.Parse(u); err == nil && p.Hostname() != "" {
		text = p.Hostname()
	}
	if advisory != "" && strings.Contains(u, advisory) {
		text = advisory
	}
	return template.URL(u), text, true
}

func fillRuns(v *view, in Input, loc *time.Location) {
	if in.RunsNote != "" {
		v.RunsNote = in.RunsNote
		return
	}
	if len(in.Runs) == 0 {
		v.RunsNote = "No run history yet."
		return
	}
	total := len(in.Runs)
	shown := append([]Run(nil), in.Runs...)
	if len(shown) > recentRuns {
		shown = shown[len(shown)-recentRuns:]
	}
	for i, j := 0, len(shown)-1; i < j; i, j = i+1, j-1 {
		shown[i], shown[j] = shown[j], shown[i]
	}
	keys := extraKeys(shown)
	for _, k := range keys {
		v.ExtraHeaders = append(v.ExtraHeaders, strings.ReplaceAll(k, "_", " "))
	}
	for _, r := range shown {
		v.RunRows = append(v.RunRows, runToRow(r, loc, keys))
	}
	v.HealthHint = healthHint(v.RunRows, total)
}

func extraKeys(runs []Run) []string {
	set := map[string]bool{}
	for _, r := range runs {
		for k := range r.Extra {
			set[k] = true
		}
	}
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func runToRow(r Run, loc *time.Location, keys []string) runRow {
	extra := make([]string, len(keys))
	if r.Unreadable {
		for i := range extra {
			extra[i] = "-"
		}
		return runRow{When: "unreadable record", Outcome: "unreadable", By: "-", Sources: "-", Peak: "-", Failed: "-", Level: "bad", Extra: extra}
	}
	when, ok := formatTime(r.StartedAt, loc)
	if !ok {
		when = "unreadable time"
	}
	row := runRow{When: when, By: launched(r.LaunchedBy), Sources: sourceCell(r), Peak: peakCell(r), Failed: failCell(r), Extra: extra}
	switch r.Outcome {
	case "ok":
		row.Outcome, row.Level = "ok", "ok"
	case "failed":
		row.Outcome, row.Level = "failed", "bad"
	case "offline":
		row.Outcome, row.Level = "offline", "warn"
	case "interrupted_by_sleep":
		row.Outcome, row.Level = "interrupted", "bad"
	default:
		row.Outcome, row.Level = "unreadable", "bad"
	}
	for i, k := range keys {
		if s, ok := r.Extra[k]; ok {
			extra[i] = s
		} else {
			extra[i] = "not recorded"
		}
	}
	return row
}

func launched(s string) string {
	switch s {
	case "schedule":
		return "scheduled"
	case "hand":
		return "by hand"
	case "":
		return "-"
	default:
		return "unknown"
	}
}

func sourceCell(r Run) string {
	if r.SourcesDue == 0 && r.SourcesExamined == 0 {
		return "-"
	}
	return fmt.Sprintf("%d of %d", r.SourcesExamined, r.SourcesDue)
}

func peakCell(r Run) string {
	p, g := mb(r.PeakMemoryMB), mb(r.GoPeakMB)
	switch {
	case p == "" && g == "":
		return "not measured"
	case p == "":
		return "not measured | Go " + g
	case g == "":
		return p + " | Go not recorded"
	default:
		return p + " | Go " + g
	}
}

func mb(v float64) string {
	if v <= 0 || math.IsNaN(v) || math.IsInf(v, 0) {
		return ""
	}
	if v == math.Trunc(v) {
		return fmt.Sprintf("%.0f MB", v)
	}
	return fmt.Sprintf("%.1f MB", v)
}

func failCell(r Run) string {
	codes := validCodes(r.FailedBecause)
	switch {
	case len(codes) > 0:
		return strings.Join(codes, ", ")
	case len(r.FailedBecause) > 0:
		return "not in code form"
	case r.Outcome == "failed":
		return "not recorded"
	default:
		return "-"
	}
}

func healthHint(rows []runRow, total int) string {
	if len(rows) == 0 {
		return ""
	}
	var failed, interrupted, offline, bad int
	for _, r := range rows {
		switch r.Outcome {
		case "failed":
			failed++
		case "interrupted":
			interrupted++
		case "offline":
			offline++
		case "unreadable":
			bad++
		}
	}
	var parts []string
	add := func(n int, one, many string) {
		if n > 0 {
			parts = append(parts, countNoun(n, one, many))
		}
	}
	add(failed, "failed run", "failed runs")
	add(interrupted, "interrupted run", "interrupted runs")
	add(offline, "offline run", "offline runs")
	add(bad, "unreadable record", "unreadable records")
	if len(parts) == 0 {
		if total > len(rows) {
			return fmt.Sprintf("Recent runs finished ok, the latest %d of %d runs.", len(rows), total)
		}
		return "Recent runs finished ok."
	}
	scope := fmt.Sprintf("the latest %d runs", len(rows))
	if total > len(rows) {
		scope = fmt.Sprintf("the latest %d of %d runs", len(rows), total)
	}
	return joinAnd(parts) + " in " + scope + "."
}

func joinAnd(parts []string) string {
	switch len(parts) {
	case 0:
		return ""
	case 1:
		return parts[0]
	default:
		return strings.Join(parts[:len(parts)-1], ", ") + " and " + parts[len(parts)-1]
	}
}

func areaCodes(sc *Scan) []string {
	if sc == nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, c := range sc.Areas {
		if namePattern.MatchString(c) && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	sort.Strings(out)
	return out
}

func areaLine(code string) (string, bool) {
	word := strings.ReplaceAll(code, "_", " ")
	switch code {
	case "windows":
		word = "Windows"
	case "ai_tooling":
		word = "AI tooling"
	}
	return word + " was not fully checked.", true
}

func readerLine(r Reader) (string, bool) {
	if !namePattern.MatchString(r.Name) {
		return "", false
	}
	var verb string
	switch r.Status {
	case "failed":
		verb = "failed"
	case "below_floor":
		verb = "reported fewer items than usual"
	case "dropped_by_half":
		verb = "reported about half as many items as the time before"
	default:
		return "", false
	}
	line := r.Name + " " + verb
	detail, hidden := oneLine(r.Detail)
	if detail != "" {
		line += ": " + detail
	}
	if hidden {
		line += " (hidden text removed)"
	}
	return line + ".", true
}

func validCodes(list []string) []string {
	var out []string
	for _, c := range list {
		if codePattern.MatchString(c) {
			out = append(out, c)
		}
	}
	return out
}

func hasCode(sc *Scan, code string) bool {
	if sc == nil {
		return false
	}
	for _, c := range sc.FailedBecause {
		if c == code {
			return true
		}
	}
	return false
}

func parseTime(s string) (time.Time, bool) {
	if s == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

func formatTime(s string, loc *time.Location) (string, bool) {
	t, ok := parseTime(s)
	if !ok {
		return "", false
	}
	if loc == nil {
		loc = time.Local
	}
	return t.In(loc).Format("2006-01-02 15:04"), true
}
