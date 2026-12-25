package runner

import (
	"context"
	"path/filepath"
	"time"

	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/paths"
	"github.com/patchseer/patchseer/internal/popup"
	"github.com/patchseer/patchseer/internal/records"
	"github.com/patchseer/patchseer/internal/state"
)

// PopupState is delivery.json's popups block. It names no software: an urgent item is owed by its ID.
type PopupState struct {
	// Owed is each urgent item whose pop-up Windows has not accepted yet, and when it opened.
	Owed       map[string]time.Time `json:"owed,omitempty"`
	LastWeekly time.Time            `json:"last_weekly,omitzero"`
	FirstScan  time.Time            `json:"first_scan,omitzero"`
	// Announced is the newest PatchSeer version whose pop-up Windows has accepted.
	Announced string `json:"announced,omitempty"`
}

// owe adds the urgent items this run opened.
func (s *PopupState) owe(store findings.Store, now time.Time) {
	for _, r := range store {
		if r == nil || !r.OpenUrgent(now) || !r.Urgent.OpenedAt.Equal(now) {
			continue
		}
		if s.Owed == nil {
			s.Owed = map[string]time.Time{}
		}
		s.Owed[r.Urgent.ID] = now
	}
}

// PopupStatus is status.json's popups block. Urgent, Weekly and NewVersion are fixed codes: off, practice, idle
// (nothing to show), shown (Windows accepted it), pending (owed; this run was interrupted),
// turned_off (for PatchSeer), all_turned_off, blocked_by_policy, not_registered, failed, dropped
// (failed, and no longer tried), unchecked (Windows could not be asked), unsupported.
type PopupStatus struct {
	Urgent     string `json:"urgent"`
	Weekly     string `json:"weekly"`
	NewVersion string `json:"new_version"`
	Owed       int    `json:"owed"` // urgent items whose pop-up is still owed
}

const (
	popupOwedFor = 7 * 24 * time.Hour
	// Two hours under a week, so a scan that starts a little earlier than last week's, or a clock
	// change, does not put the pop-up off to the next slot.
	popupWeek               = 7*24*time.Hour - 2*time.Hour
	popupFrom, popupUntil   = 7, 21 // the hours of the pop-ups that can wait, local
	noteOwedDropped         = "an urgent item's pop-up was not shown within 7 days and is no longer tried"
	notePopupStateUnread    = "delivery.json or findings.json unreadable: no pop-up this run"
	notePopupStateUnwritten = "delivery.json not written after the pop-ups: one may be shown again"
)

// deliverPopups shows the pop-ups this run owes, after URGENT.md and the report are written: one for
// all urgent items still owed, the weekly one, and one for each newer PatchSeer. An urgent item stays owed until Windows accepts
// its pop-up, it is closed, or a try fails when 7 days have passed. Offline runs show them too. With nothing to show, Windows
// is asked whether it could be, so a pop-up that would not appear is known before the day it matters.
// It gives whether the page has something to say about it. A pop-up never fails the run.
func deliverPopups(ctx context.Context, p paths.Paths, env Env, st *Status, now time.Time, loc *time.Location, fixSoon func() int) bool {
	if env.Popup == nil {
		return false
	}
	ps := &PopupStatus{Urgent: "idle", Weekly: "idle", NewVersion: "idle"}
	st.Popups = ps
	if p.Practice {
		ps.Urgent, ps.Weekly, ps.NewVersion = "practice", "practice", "practice"
		return false
	}
	if !env.Settings.PopupUrgent {
		ps.Urgent = "off"
	}
	if !env.Settings.PopupWeekly {
		ps.Weekly = "off"
	}
	if !env.Settings.PopupNewVersion {
		ps.NewVersion = "off"
	}
	said := func() bool { // is there something for the page to say?
		quiet := map[string]bool{"off": true, "idle": true, "shown": true}
		return !quiet[ps.Urgent] || !quiet[ps.Weekly] || !quiet[ps.NewVersion]
	}
	idle := func(code string) {
		for _, s := range []*string{&ps.Urgent, &ps.Weekly, &ps.NewVersion} {
			if *s == "idle" {
				*s = code
			}
		}
	}
	check := func() {
		if env.PopupCheck == nil || ps.Urgent != "idle" && ps.Weekly != "idle" && ps.NewVersion != "idle" {
			return
		}
		switch r := env.PopupCheck(); r {
		case "":
		case popup.Failed:
			idle("unchecked")
		default:
			idle(string(r))
		}
	}
	var d DeliveryState
	var store findings.Store
	_, errD := state.ReadJSON(filepath.Join(p.State, "delivery.json"), &d)
	_, errS := state.ReadJSON(filepath.Join(p.State, "findings.json"), &store)
	if errD != nil || errS != nil { // left as they are: the next run that matches names and replaces them
		st.Notes = append(st.Notes, notePopupStateUnread)
		idle(string(popup.Failed))
		return said()
	}
	programs, late := d.Popups.owedPrograms(store, now, env.Settings.PopupUrgent)
	ps.Owed = len(d.Popups.Owed)
	if st.Outcome == "interrupted_by_sleep" { // redone next run, which shows it
		if ps.Owed > 0 {
			ps.Urgent = "pending"
		}
		check()
		return said()
	}

	ctx = context.WithoutCancel(ctx) // a run that used up its time still says what is urgent
	page := filepath.Join(p.Digest, "report.html")
	asked := false
	show := func(t popup.Toast) string {
		asked = true
		r, _ := env.Popup(ctx, t) // the error is for `patchseer popup-test`: status.json carries codes
		return string(r)
	}
	if len(programs) > 0 {
		if ps.Urgent = show(popup.UrgentToast(programs, page)); ps.Urgent == string(popup.Shown) {
			d.Popups.Owed = nil
		} else {
			for _, id := range late {
				delete(d.Popups.Owed, id)
				st.Notes = append(st.Notes, noteOwedDropped)
			}
			if len(d.Popups.Owed) == 0 && ps.Urgent == string(popup.Failed) {
				ps.Urgent = "dropped"
			}
		}
		ps.Owed = len(d.Popups.Owed)
	}
	if d.Popups.FirstScan.IsZero() || d.Popups.FirstScan.After(now) {
		d.Popups.FirstScan = now
	}
	if d.Popups.LastWeekly.After(now) {
		d.Popups.LastWeekly = now
	}
	last := d.Popups.LastWeekly
	if last.IsZero() {
		last = d.Popups.FirstScan
	}
	hour := now.In(loc).Hour()
	daytime := hour >= popupFrom && hour < popupUntil
	if env.Settings.PopupWeekly && now.Sub(last) >= popupWeek && daytime {
		if n := fixSoon(); n > 0 {
			if ps.Weekly = show(popup.WeeklyToast(n, page)); ps.Weekly == string(popup.Shown) {
				d.Popups.LastWeekly = now
			}
		}
	}
	// A version told of and then taken back is forgotten, or it would silence every one below it.
	if r := st.Release; r != nil {
		if cmp, ok := records.CompareReleases(r.Latest, d.Popups.Announced); ok && cmp < 0 {
			d.Popups.Announced = r.Latest
		}
	}
	if env.Settings.PopupNewVersion && daytime {
		if v := unannounced(st.Release, d.Popups.Announced); v != "" {
			if ps.NewVersion = show(popup.VersionToast(v, page)); ps.NewVersion == string(popup.Shown) {
				d.Popups.Announced = v
			}
		}
	}
	if err := state.WriteJSON(filepath.Join(p.State, "delivery.json"), d); err != nil {
		st.Notes = append(st.Notes, notePopupStateUnwritten)
	}
	if !asked {
		check()
	}
	return said()
}

// unannounced is the newer version to tell of, or "" when there is none or it has been told.
func unannounced(r *ReleaseStatus, announced string) string {
	if r == nil || r.State != "newer" {
		return ""
	}
	if cmp, ok := records.CompareReleases(r.Latest, announced); ok && cmp <= 0 {
		return ""
	}
	return r.Latest
}

// popupName is the program a pop-up names: plain "Windows", not "Windows (windows11, x64)".
func popupName(r *findings.Record) string {
	if r.Reader == "windows" {
		return "Windows"
	}
	return r.Product
}

// owedPrograms drops what is no longer owed (closed, or urgent pop-ups turned off) and gives the
// programs of the rest, each once, in URGENT.md's order. late are the items owed for 7 days: they get
// this scan's try, and no more.
func (s *PopupState) owedPrograms(store findings.Store, now time.Time, on bool) (programs []popup.Program, late []string) {
	if !on {
		s.Owed = nil
		return nil, nil
	}
	for k, r := range store {
		if r == nil {
			delete(store, k)
		}
	}
	open, _ := store.Open(now)
	keep := map[string]time.Time{}
	at := map[string]int{}
	for _, r := range open {
		since, ok := s.Owed[r.Urgent.ID]
		if !ok {
			continue
		}
		if since.After(now) { // the clock was moved back
			since = now
		}
		if now.Sub(since) >= popupOwedFor {
			late = append(late, r.Urgent.ID)
		}
		keep[r.Urgent.ID] = since
		name := popupName(r)
		i, named := at[name]
		if !named {
			i = len(programs)
			at[name], programs = i, append(programs, popup.Program{Name: name, NoPatch: true})
		}
		programs[i].NoPatch = programs[i].NoPatch && r.NoPatch // one update to install: "update it" speaks
		if r.Reason == findings.ReasonMalicious {              // a name flagged twice: "remove it" speaks
			programs[i].Malicious = true
		}
	}
	s.Owed = keep
	return programs, late
}
