package runner

import (
	"cmp"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/patchseer/patchseer/internal/delivery"
	"github.com/patchseer/patchseer/internal/paths"
	"github.com/patchseer/patchseer/internal/sources"
	"github.com/patchseer/patchseer/internal/state"
)

// DigestState is state\digest.json: the local day of the last digest and when it was written.
type DigestState struct {
	LastDate    string    `json:"last_date,omitempty"`
	LastWritten time.Time `json:"last_written,omitzero"`
}

// DigestSummary is status.json's digest block: counts and dates only (spec §7.3).
type DigestSummary struct {
	Written  bool   `json:"written"`
	Date     string `json:"date,omitempty"`
	LastDate string `json:"last_date,omitempty"`
	Pending  int    `json:"pending"`
	Dropped  int    `json:"dropped"`
	Pruned   int    `json:"pruned"`
}

// digestFromState is the digest block of a run whose write stage set none (offline: no match step;
// interrupted: nothing committed), from digest.json and pending.json on disk, which such a run never
// changes (milestone 5, Question 79). A missing file is empty; an unreadable one is false, and never
// fails this run: the next run that matches fails once on it and re-baselines (milestone 4).
func digestFromState(stateDir string) (*DigestSummary, bool) {
	var dg DigestState
	var pd delivery.Pending
	if _, err := state.ReadJSON(filepath.Join(stateDir, "digest.json"), &dg); err != nil {
		return nil, false
	}
	if _, err := state.ReadJSON(filepath.Join(stateDir, "pending.json"), &pd); err != nil {
		return nil, false
	}
	return &DigestSummary{LastDate: dg.LastDate, Pending: len(pd.Items), Dropped: pd.Dropped}, true
}

// digestRun is what the sources step of this run saw: the list fetched on this PC, the health
// before the run and this run's outcomes.
type digestRun struct {
	fetched []sources.Source
	prev    map[string]sources.Health
	outs    []sources.Outcome
}

// writeDigest is the write stage's digest (spec §3.2, §7.1): only for a run that matched and was not
// interrupted, before the commit. When the day's digest is due it is written, and only then are the
// pending store cleared (its Seen kept), the findings marked and old digests pruned; a digest that
// could not be written fails the run and keeps everything for the next one (Question 71).
func writeDigest(p paths.Paths, env Env, m *matchState, st *Status, run *failures, in digestRun, now time.Time) {
	loc := env.Match.Loc
	if loc == nil {
		loc = time.Local
	}
	exists := func(name string) bool { _, err := os.Lstat(filepath.Join(p.Digest, name)); return err == nil }
	date, due, already := delivery.DigestDue(now, loc, m.dg.LastDate, exists)
	st.Digest = &DigestSummary{LastDate: m.dg.LastDate, Pending: len(m.pending.Items), Dropped: m.pending.Dropped}
	if already && m.dg.LastDate != date { // Question 66: the day counts as written; its items wait for tomorrow's
		m.dg.LastDate = date
		st.Digest.LastDate = date
		note := "today's digest file already exists: not rewritten"
		if !delivery.OursAt(filepath.Join(p.Digest, delivery.DigestName(date))) {
			note = "today's digest not written: the digest folder holds another file of that name"
		}
		st.Notes = append(st.Notes, note)
	}
	if !due {
		return
	}

	health := maps.Clone(in.prev)
	if health == nil {
		health = map[string]sources.Health{}
	}
	for _, o := range in.outs {
		health[o.Source.ID] = o.Health
	}
	var ds delivery.DigestSources
	outlets, examinedOutlets := map[string]bool{}, map[string]bool{}
	for _, s := range in.fetched {
		h := health[s.ID]
		ds.Fetched++
		if h.State.Examined() {
			ds.Examined++
		} else {
			stateText := string(h.State)
			if stateText == "" {
				stateText = "not fetched yet"
			}
			ds.Failing = append(ds.Failing, delivery.SourceNote{Name: s.Name, State: stateText, Detail: h.Detail})
		}
		if s.Role == "headline" {
			outlets[s.Outlet] = true
			if h.State.Examined() {
				examinedOutlets[s.Outlet] = true
			}
		}
	}
	// Every gap any run found since the last digest, this one's included (final review I1): a later
	// fetch of the same source clears its health's note.
	for _, g := range m.pending.Gaps {
		ds.Gaps = append(ds.Gaps, delivery.SourceNote{Name: g.Name, Detail: g.Note})
	}
	ds.HeadlineOutlets, ds.HeadlineOutletsExamined = len(outlets), len(examinedOutlets)

	var notFully []string
	for area, v := range st.WatchAreas {
		if v == "not_fully_checked" {
			notFully = append(notFully, area)
		}
	}
	slices.Sort(notFully)
	open, acked := m.store.Open(now)
	affects, possibly := m.store.ForDigest(now)
	var mentions, notices []delivery.PendingItem
	for _, it := range m.pending.Items {
		if len(it.Mentions) > 0 {
			mentions = append(mentions, it)
		}
		if it.Role == "notice" {
			notices = append(notices, it)
		}
	}
	for _, list := range [][]delivery.PendingItem{mentions, notices} {
		slices.SortStableFunc(list, func(a, b delivery.PendingItem) int {
			if c := b.Published.Compare(a.Published); c != 0 {
				return c
			}
			return cmp.Compare(a.Title, b.Title)
		})
	}
	cov := delivery.DigestCoverage{ResolvedSince: m.pending.Resolved, PendingDropped: m.pending.Dropped,
		NeedsMappingKeys: slices.Sorted(slices.Values(st.Translations.Unmapped)), Notes: st.Notes}
	cov.SetAside = m.store.CountSetAside(now, m.delivery.LastMatched)
	if st.OSV != nil {
		cov.OSVNotChecked, cov.OSVNotSentPrivate = st.OSV.NotChecked, st.OSV.NotSentPrivate
	}
	d := delivery.Digest{
		Date: date, Now: now, CoversFrom: m.dg.LastWritten, Loc: loc,
		Outcome: st.Outcome, FailedBecause: st.FailedBecause, StoreOK: m.storeOK,
		Sources: ds, Items: st.InventoryItems, NeedsMapping: st.Translations.NeedsMapping, NotFullyChecked: notFully,
		Open: open, Acked: acked, AffectsYou: affects, Possibly: possibly,
		Mentions: mentions, Notices: notices,
		Talks: delivery.NewTalks(m.pending.Items), Stories: delivery.TopStories(m.pending.Items, 5),
		Coverage: cov,
	}
	if err := delivery.WriteDigest(p.Digest, delivery.DigestName(date), delivery.DigestMarkdown(d)); err != nil {
		st.Outcome = "failed"
		run.fail("digest_not_written", "the digest could not be written; what it would have held is kept for the next run")
		return
	}

	dropped := m.pending.Dropped
	m.store.MarkInDigest()
	m.pending = delivery.Pending{Seen: m.pending.Seen} // what was listed stays remembered (undated sources)
	m.dg = DigestState{LastDate: date, LastWritten: now}
	n, skipped := delivery.PruneDigests(p.Digest, now.In(loc))
	if n > 0 {
		st.Notes = append(st.Notes, fmt.Sprintf("%d digest(s) older than 90 days deleted", n))
	}
	if skipped != "" {
		st.Notes = append(st.Notes, skipped)
	}
	st.Digest = &DigestSummary{Written: true, Date: date, LastDate: date, Dropped: dropped, Pruned: n}
}
