package runner

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/patchseer/patchseer/internal/advisory"
	"github.com/patchseer/patchseer/internal/delivery"
	"github.com/patchseer/patchseer/internal/feeds"
	"github.com/patchseer/patchseer/internal/fetch"
	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/match"
	"github.com/patchseer/patchseer/internal/osv"
	"github.com/patchseer/patchseer/internal/paths"
	"github.com/patchseer/patchseer/internal/records"
	"github.com/patchseer/patchseer/internal/sources"
	"github.com/patchseer/patchseer/internal/state"
	"github.com/patchseer/patchseer/internal/translate"
	"github.com/patchseer/patchseer/internal/version"
)

// MatchDeps are the match step's requests: Post and Get are the fetch client's, Pace(every) waits
// every between two requests (with the context), Getenv reads the push address, Loc is the local
// time zone for URGENT.md. Env.Match nil means no match step (milestone 1-3a tests).
type MatchDeps struct {
	Post   func(ctx context.Context, url, contentType string, body []byte) (*fetch.Response, error)
	Get    func(context.Context, fetch.Request) (*fetch.Response, error)
	Pace   func(every time.Duration) func(context.Context) error
	Getenv func(string) string
	Loc    *time.Location
}

// DeliveryState is state\delivery.json: what the delivery of urgent items still owes.
type DeliveryState struct {
	PendingPush int       `json:"pending_push"`
	LastMatched time.Time `json:"last_matched,omitzero"`
	LastPushed  time.Time `json:"last_pushed,omitzero"`
	// Popups is what the Windows pop-ups still owe, apart from the phone push's count.
	Popups PopupState `json:"popups,omitzero"`
}

// Per-run budgets, each also bounded by the run's 15 minutes.
const (
	recordsBudget, recordsEvery = 400, 250 * time.Millisecond // 4 a second
	msrcBudget, msrcEvery       = 300, 200 * time.Millisecond // 5 a second
	// A new PC has about 4,170 documents to read: with more than twice the budget waiting, a scan reads
	// up to 1,200, and stops after 4 minutes so that a slow line leaves time for the package check.
	msrcCatchUp, msrcCatchUpFor = 1200, 4 * time.Minute
	osvBudget, osvEvery         = 500, 100 * time.Millisecond // 10 a second
	msrcChangesSource           = "msrc-csaf-changes"
	githubSource, nodeSource    = "gh-advisories", "node-security-wg"
)

// Milestone 3c's answers, one line each to change: CISA's ADP "Exploitation: active" counts as
// exploited (Question 33); the bundle reads at most 3 days a run, 7 back (Question 40); EPSS is
// fetched once a day.
const (
	cisaActiveIsExploited                = true
	bundleDaysPerRun, bundleLookbackDays = 3, 7
	epssEvery                            = 24 * time.Hour
)

// matchInputs are the sources whose whole list is matched every run: this run's body, else the
// cached one when the source's last state is examined (spec §5.1).
var matchInputs = []string{"kev", "chrome-releases-stable", "edge-relnotes-security", "brave-latest",
	"vsmarketplace-removed", "chrome-mal-ids", "malext-sentry", nodeSource, match.MSAdvisoriesSource, match.MSProductsSource}

// matchState is one run's match step: what it read and decided, kept for the commit.
type matchState struct {
	p         paths.Paths
	store     findings.Store
	storeOK   bool   // findings.json was readable this run (else the store was re-baselined)
	pushAddr  string // never logged, stored or printed
	pushState string // off | invalid | on
	cves      map[string]records.CVEEntry
	msrc      map[string]records.MSRCEntry
	osvCache  map[string]osv.Cached
	delivery  DeliveryState
	examined  int
	// Milestone 3c: the GitHub repos' lists, the bundle's records of watched programs, match.json.
	github         map[string]records.RepoAdvisories
	programRecords map[string]match.ProgramRecord
	ms             MatchState
	// Milestone 4: what waits for the next digest, and when the last one was written.
	pending delivery.Pending
	dg      DigestState
}

// matchInputsParsed are the parsed snapshot inputs; avail says which were usable this run, dropped
// how many entries of a usable input could not be read (KEV's IDs that are not CVE IDs).
type matchInputsParsed struct {
	avail   map[string]bool
	dropped map[string]int
	kev     []advisory.KEVEntry
	chrome  []advisory.ChromeRelease
	edge    []advisory.EdgeRelease
	brave   []advisory.BraveRelease
	removed []advisory.RemovedExtension
	lists   map[string]map[string]bool
	node    []advisory.NodeVuln
	// Microsoft's advisories (ADV...) by ID, and the Windows editions they name as affected.
	msAdvisories map[string]advisory.MSAdvisory
	msProducts   []advisory.MSProduct
	msNamed      map[string]bool // the advisories that name any product
}

// atMost is pace until limit of awake time has gone by, and then an error, which ends the fetch loop
// it paces. A clock that cannot be read sets no limit: the run's own 15 minutes still do.
func atMost(clock Clock, limit time.Duration, pace func(context.Context) error) func(context.Context) error {
	start, err := clock.Awake()
	if err != nil {
		return pace
	}
	return func(ctx context.Context) error {
		if now, err := clock.Awake(); err == nil && now-start >= limit {
			return errors.New("this step's time is used up")
		}
		return pace(ctx)
	}
}

// runMatch is the match step (spec §6): after the sources step, only when the network is up. It
// reads its stores fail-loud, fetches CVE records, MSRC documents, OSV answers and the update-check,
// runs every matcher, applies the findings to the store and fills the status. Nothing is written
// here: commit does that once the outcome is known.
func runMatch(ctx context.Context, p paths.Paths, env Env, st *Status, run *failures, outs []sources.Outcome,
	prevHealth map[string]sources.Health, all []inventory.Item, byReader map[string][]inventory.Item, failed map[string]bool,
	entries []translate.Entry, now time.Time) *matchState {
	d := env.Match
	m := &matchState{p: p}
	m.store, m.storeOK = readState[findings.Store](run, filepath.Join(p.State, "findings.json"),
		"findings_unreadable", "findings.json unreadable; findings reset")
	for k, r := range m.store { // a "key": null entry would be a nil record
		if r == nil {
			delete(m.store, k)
		}
	}
	m.cves, _ = readState[map[string]records.CVEEntry](run, filepath.Join(p.State, "cve-records.json"),
		"cve_records_unreadable", "cve-records.json unreadable; CVE records are fetched again")
	m.msrc, _ = readState[map[string]records.MSRCEntry](run, filepath.Join(p.State, "msrc-docs.json"),
		"msrc_docs_unreadable", "msrc-docs.json unreadable; MSRC documents are fetched again")
	m.osvCache, _ = readState[map[string]osv.Cached](run, filepath.Join(p.State, "osv-vulns.json"),
		"osv_cache_unreadable", "osv-vulns.json unreadable; OSV details are fetched again")
	m.delivery, _ = readStruct[DeliveryState](run, filepath.Join(p.State, "delivery.json"),
		"delivery_state_unreadable", "delivery.json unreadable; delivery state reset")
	m.github, _ = readState[map[string]records.RepoAdvisories](run, filepath.Join(p.State, "github-advisories.json"),
		"github_advisories_unreadable", "github-advisories.json unreadable; GitHub advisories are read again")
	var programRecordsOK bool
	m.programRecords, programRecordsOK = readState[map[string]match.ProgramRecord](run, filepath.Join(p.State, "program-records.json"),
		"program_records_unreadable", "program-records.json unreadable; the bundle's records of watched programs reset")
	m.ms, _ = readStruct[MatchState](run, filepath.Join(p.State, "match.json"),
		"match_state_unreadable", "match.json unreadable; the bundle day and failure streaks reset")
	m.pending, _ = readStruct[delivery.Pending](run, filepath.Join(p.State, "pending.json"),
		"pending_unreadable", "pending.json unreadable; items waiting for the digest reset")
	m.dg, _ = readStruct[DigestState](run, filepath.Join(p.State, "digest.json"),
		"digest_state_unreadable", "digest.json unreadable; the last digest's date reset")

	in := parseInputs(outs, prevHealth, env.SourceDeps.Cached, st)

	// CVE records for every KEV entry (Question 6). Without this run's KEV list nothing is asked
	// and the stored records stay (Backfill keeps only CVEs the list names).
	var bst records.BackfillStat
	recs := m.cves
	if in.avail["kev"] {
		recs, bst = records.Backfill(ctx, in.kev, m.cves, d.Get, now, recordsBudget, d.Pace(recordsEvery))
	}
	m.cves = recs

	// MSRC documents for every changed row of changes.csv.
	var rows []feeds.Item
	changesExamined := false
	for _, o := range outs {
		if o.Source.ID == msrcChangesSource {
			rows, changesExamined = o.Items, o.Health.State.Examined()
		}
	}
	if !changesExamined && !attempted(outs, msrcChangesSource) {
		changesExamined = prevHealth[msrcChangesSource].State.Examined()
	}
	changed := map[string]time.Time{}
	for _, r := range rows {
		if t, ok := changed[r.ID]; !ok || r.Published.After(t) {
			changed[r.ID] = r.Published
		}
	}
	// wanted: the documents open Windows items came from (3b second review M3), acknowledged or not (an
	// acknowledged item can still resolve): fetched again whatever their age when the store lacks
	// them, and kept past a year, so the read rule never holds such an item for ever.
	wanted := map[string]bool{}
	for _, r := range m.store {
		if r.Reader == "windows" && r.Urgent != nil && r.Urgent.ResolvedAt.IsZero() {
			wanted[r.Advisory] = true
		}
	}
	// And the CVEs Microsoft's advisories name, the same for every PC: without the document that has the fix,
	// an advisory that never lists one would say again that there is none.
	for _, a := range in.msAdvisories {
		for _, cve := range a.CVEs {
			wanted[cve] = true
		}
	}
	queue, refused := records.MSRCQueue(rows, m.msrc, now, wanted)
	if refused > 0 {
		st.Notes = append(st.Notes, fmt.Sprintf("%d MSRC change row(s) refused: not a document path", refused))
	}
	budget := msrcBudget
	if len(queue) > 2*msrcBudget {
		budget = msrcCatchUp
	}
	docs, mst := records.FetchMSRC(ctx, queue, changed, m.msrc, d.Get, now, budget, atMost(env.Clock, msrcCatchUpFor, d.Pace(msrcEvery)))
	listed := len(docs) // read or tried, and those still waiting for a first read
	for _, path := range queue {
		if _, ok := docs[path]; !ok {
			listed++
		}
	}
	records.PruneMSRC(docs, now, wanted)
	m.msrc = docs

	// OSV: exactly osv.Build's plan, nothing else (spec §2.3).
	plan := osv.Build(all)
	res, cache := osv.Check(ctx, plan, m.osvCache, osv.Deps{Post: d.Post, Get: d.Get, Pace: d.Pace(osvEvery)}, now, osvBudget)
	m.osvCache = cache

	// The update-check: the Chrome reader's Chrome-store extension IDs only (spec §2.3 item 2).
	var ids []string
	byBrowser := map[string][]inventory.Item{}
	chromeMajor := ""
	for _, it := range all {
		switch {
		case it.Kind == inventory.KindBrowserExt:
			reader := it.Extra["browser"]
			byBrowser[reader] = append(byBrowser[reader], it)
			if reader == "chrome" && it.Extra["store"] == "chrome_web_store" {
				ids = append(ids, strings.ToLower(it.ID))
			}
		case it.Kind == inventory.KindProgram && translate.Normalize(it.Name) == "google chrome":
			chromeMajor, _, _ = strings.Cut(it.Version, ".")
		}
	}
	verdicts, notAnswered := map[string]advisory.ExtensionVerdict{}, 0
	if len(ids) > 0 {
		verdicts, notAnswered = records.UpdateCheck(ctx, ids, chromeMajor, d.Get)
	}
	if len(ids) > 0 && notAnswered > 0 { // 3b Deviation 16: /doctor fails after 4 in a row
		m.ms.UpdateCheckFailedRuns++
	} else {
		m.ms.UpdateCheckFailedRuns = 0
	}

	// GitHub advisories (spec §5.2): this run's repo bodies merged into the stored lists. A gated
	// repo's list resolves its findings only while it is within 48 h (per repo, never in status).
	var ghSrc *sources.Source
	var nodeGate *sources.Gate
	for i := range env.Sources {
		switch env.Sources[i].ID {
		case githubSource:
			ghSrc = &env.Sources[i]
		case nodeSource:
			nodeGate = env.Sources[i].WhenInstalled
		}
	}
	var ghStat records.GitHubStat
	repos := map[string]match.RepoInput{}
	repoAvailable := map[string]bool{}
	if ghSrc != nil {
		var bodies map[string][]byte // nil when the source was not attempted this run
		for _, o := range outs {
			if o.Source.ID == githubSource {
				bodies = o.RepoBodies
			}
		}
		m.github, ghStat = records.MergeGHSA(m.github, bodies, ghSrc.Repos, now)
		// One RepoInput per gate key: a labelled key (anthropics/claude-code#desktop) shares its
		// repository's stored list and availability (milestone 3d, Task 11).
		for key, g := range ghSrc.RepoWhenInstalled {
			r := sources.RepoOf(key)
			stored, ok := m.github[r]
			fresh := ok && stored.Fresh(now)
			repos[key] = match.RepoInput{Gate: g, Stored: stored, Fresh: fresh}
			repoAvailable["gh-advisories:"+r] = fresh
		}
	}

	// A newly watched entry (a key the last committed run did not watch) gets the bundle's last
	// days read again, so its older records are kept too (Question 47). A match.json from before
	// milestone 3d has no keys: nothing is known to be new, so nothing is rewound.
	utc := now.UTC()
	midnight := time.Date(utc.Year(), utc.Month(), utc.Day(), 0, 0, 0, 0, time.UTC)
	floor := midnight.AddDate(0, 0, -1-bundleLookbackDays).Format(time.DateOnly)
	for id, r := range m.programRecords { // stored before days were kept: as new as the last day read
		if r.Day == "" {
			r.Day = m.ms.BundleDay
			m.programRecords[id] = r
		}
	}
	if !slices.Contains(st.FailedBecause, "translations_invalid") {
		watched := []string{}
		for _, e := range entries {
			if e.Status == "watched" {
				watched = append(watched, e.Key)
			}
		}
		slices.Sort(watched)
		if m.ms.WatchedKeys != nil && m.ms.BundleDay != "" {
			n := 0
			for _, k := range watched {
				if !slices.Contains(m.ms.WatchedKeys, k) {
					n++
				}
			}
			if n > 0 && m.ms.BundleDay > floor {
				m.ms.BundleDay = floor
				word := "entries"
				if n == 1 {
					word = "entry"
				}
				st.Notes = append(st.Notes, fmt.Sprintf("%d newly watched %s: the last %d bundle days are read again", n, word, bundleLookbackDays))
			}
		}
		m.ms.WatchedKeys = watched
	}
	// A lost store of kept records (unreadable; a missing file is a first run, and sound) is filled
	// again from the bundle's last days (3c minor M4): the read rule would otherwise hold its items.
	if !programRecordsOK && m.ms.BundleDay != "" && m.ms.BundleDay > floor {
		m.ms.BundleDay = floor
		st.Notes = append(st.Notes, fmt.Sprintf("program-records.json was reset: the last %d bundle days are read again", bundleLookbackDays))
	}

	// The CVE List's daily bundle (spec §5.2): whole day files, the same for everyone, filtered on
	// this PC to the records naming a watched program. Not read while the translation list is
	// invalid: nothing could be kept, and the days wait for a list.
	days, missed := records.BundleDays(m.ms.BundleDay, now, bundleDaysPerRun, bundleLookbackDays)
	if slices.Contains(st.FailedBecause, "translations_invalid") {
		days, missed = nil, 0
	}
	yesterday := midnight.AddDate(0, 0, -1).Format(time.DateOnly)
	keep := match.KeepsRecord(entries)
	bundleRead, bundleKept, bundleNotYet, bundleFailed := 0, 0, false, false
	var gone []string // older days answering 404: missing days only when a later day is read (final review I3)
	for _, day := range days {
		notYet, err := records.FetchBundle(ctx, d.Get, day, filepath.Join(p.State, "cve-bundle.zip"), true)
		if notYet && day == yesterday { // published about 00:35 UTC: not yet, never a failure
			bundleNotYet = true
			break
		}
		if notYet {
			gone = append(gone, day)
			continue
		}
		var kept map[string]advisory.CVERecord
		var rejected []string
		if err == nil {
			kept, rejected, _, err = records.ReadBundle(filepath.Join(p.State, "cve-bundle.zip"), keep)
		}
		if err != nil {
			bundleFailed = true
			break
		}
		storeBundleDay(m.programRecords, day, kept, rejected, now)
		m.ms.BundleDay, m.ms.BundleFailedRuns = day, 0
		bundleRead++
		bundleKept += len(kept)
		missed += len(gone) // a later day exists: those days were never published
		gone = nil
	}
	bundleUnavailable := bundleFailed || len(gone) > 0 // a missing day with nothing after it is a failure, as before
	if bundleUnavailable {
		m.ms.BundleFailedRuns++
		st.Notes = append(st.Notes, "the CVE List's daily bundle could not be read this run")
	}
	if missed > 0 {
		st.Notes = append(st.Notes, fmt.Sprintf("may have missed %d day(s) of CVE records", missed))
	}
	match.PruneProgramRecords(m.programRecords, now)

	// The matchers. Without this run's KEV list the last known exploited set stands, so no tier is
	// lowered by a missing input (3b minor m12).
	kevMap := map[string]bool{}
	for _, k := range in.kev {
		kevMap[k.CVE] = true
	}
	if !in.avail["kev"] {
		kevMap = m.store.KnownExploited()
		st.Notes = append(st.Notes, "KEV unavailable this run: the last known exploited set stands")
	}
	var found []findings.Finding
	var covs []match.Coverage
	add := func(fs []findings.Finding, c ...match.Coverage) {
		found = append(found, fs...)
		covs = append(covs, c...)
	}
	pf, pc := match.Packages(plan, res, kevMap, all)
	// What hides packages and servers without removing them (second review I8): a configured project
	// root that is missing, and a project .mcp.json that could not be looked at.
	mcpUnseen := false
	for _, v := range st.Readers {
		mcpUnseen = mcpUnseen || v.Reader == "mcp_servers" && (v.Skipped[inventory.SkipMCPDriveMissing] > 0 || v.Skipped[inventory.SkipMCPUnreadable] > 0)
	}
	for i := range pc {
		if env.Settings.MissingRoots > 0 {
			pc[i].Cause("project_root_missing")
		}
		if mcpUnseen && pc[i].Area == match.AreaAITooling {
			pc[i].Cause("mcp_project_unread")
		}
	}
	add(pf, pc...)
	gf, gc := match.Programs(all, entries, in.kev, recs)
	if !in.avail["kev"] && gc.Status != match.StatusNotPresent {
		gc.Cause("kev_unavailable")
	}
	if slices.Contains(st.FailedBecause, "translations_invalid") {
		gc.Cause("translations_invalid") // the programs are there; the list naming them is not (second review I7)
	}
	add(gf, gc)
	told := docs
	if in.avail[match.MSAdvisoriesSource] {
		told = match.WithExploited(docs, in.msAdvisories)
	}
	wf, wc := match.Windows(all, told, kevMap)
	if wc.Status != match.StatusNotPresent {
		if mst.Pending > 0 || mst.RateLimited {
			wc.Cause("msrc_documents_pending")
		}
		if mst.Failed > 0 {
			wc.Cause("msrc_documents_failed")
		}
	}
	add(wf, wc)
	// Microsoft's advisories need both lists: the products alone do not say whether a flaw is exploited.
	advisoriesRead := in.avail[match.MSAdvisoriesSource] && in.avail[match.MSProductsSource]
	if !advisoriesRead {
		in.msProducts = nil
	}
	mf, mc := match.MSAdvisories(all, in.msProducts, in.msAdvisories, docs, kevMap)
	if !advisoriesRead && mc.Status != match.StatusNotPresent {
		mc.Cause("ms_advisories_unavailable")
	}
	for id := range in.msAdvisories {
		if advisoriesRead && !in.msNamed[id] { // whether it is about this PC cannot be told: said, never silent
			mc.Limit("ms_advisory_without_products")
		}
	}
	add(mf, mc)
	bf, bc := match.Browsers(all, in.chrome, in.edge, in.brave, kevMap)
	add(bf, bc)
	ef, ec := match.Extensions(byBrowser, in.lists, verdicts)
	add(ef, ec)
	vf, vc := match.VSCode(all, in.removed)
	add(vf, vc)
	ghf, ghc, notGated := match.GitHub(repos, all, byReader, failed, kevMap)
	add(ghf, ghc...)
	if nodeGate != nil {
		nf, nc := match.Node(in.node, *nodeGate, all, byReader, failed, kevMap)
		if !in.avail[nodeSource] && nc.Status != match.StatusNotPresent {
			nc.Cause("node_index_unavailable")
		}
		add(nf, nc)
	}
	pff, pfc := match.ProductFeeds(outs, all, byReader, failed)
	add(pff, pfc)
	rf, rc := match.Records(all, entries, m.programRecords, kevMap, cisaActiveIsExploited, m.store, now)
	if bundleUnavailable && rc.Status != match.StatusNotPresent { // spec §5.3 (final review I4)
		rc.Cause("cve_bundle_unavailable")
	}
	for _, f := range rf { // a record still naming an installed program never ages out (3c minor M5)
		if r, ok := m.programRecords[f.Advisory]; ok {
			r.Seen = now
			m.programRecords[f.Advisory] = r
		}
	}
	add(rf, rc)
	// The read rule (Question 52, 3b second review M2): an MSRC document or a bundle record clears
	// an installed item only when this run read it whole. The CVE List record kept for KEV in
	// cve-records.json is the same record a bundle day carries, and a finding through both paths
	// merges into one record with both inputs (the 3e plan review's I7).
	readWhole := map[string]map[string]bool{"msrc-docs": wc.Read, "cve-bundle": maps.Clone(rc.Read)}
	givenUp := map[string]bool{} // KEV records given up (Question 54): not read either (final review I2)
	for id, e := range recs {
		if !e.NoRecord && e.Record.ID != "" {
			readWhole["cve-bundle"][id] = true
		}
		if e.GivenUp() {
			givenUp[id] = true
		}
	}
	covs = match.MergeCoverage(covs) // several matchers report one area: none overwrites another

	// Resolution (spec §7.4): an urgent item absent this run resolves only when its reader was
	// sound and every input it came from was available this run.
	readerOK := map[string]bool{}
	for _, v := range st.Readers {
		// not_present: the reader looked and the product is gone, which is a fix (final review I3).
		// dropped_by_half is half a list gone, and Unread is files present but not read: neither
		// was examined, so nothing from that reader resolves this run (Question 42, 3b minor m8).
		readerOK[v.Reader] = (v.Status == "ok" || v.Status == "empty" || v.Status == "not_present") && v.Unread == 0
	}
	// The user's own list failed to load: the programs it names were not looked at, so nothing found
	// through a list clears (second review I7). Browser findings share the programs reader but not the
	// list, so this is an input, not the reader. The shared list always loads, so whether an installed
	// program was looked at is asked per program: decided holds those the list watches or ignores.
	decided := map[string]bool{}
	for _, e := range entries {
		if e.Status == "watched" || e.Status == "ignored" {
			decided["program:"+e.Key] = true
		}
	}
	// The view is gone, not the product (second review I8): nothing those readers found before clears.
	if env.Settings.MissingRoots > 0 {
		readerOK["lockfiles"], readerOK["mcp_servers"] = false, false
	}
	if mcpUnseen {
		readerOK["mcp_servers"] = false
	}
	available := map[string]bool{
		"osv":          len(res.NotChecked) == 0,
		"kev-records":  in.avail["kev"] && bst.Pending == 0 && !bst.RateLimited,
		"msrc-docs":    changesExamined && mst.Pending == 0 && mst.Failed == 0 && !mst.RateLimited,
		"update-check": notAnswered == 0,
		"kev":          in.avail["kev"],
		"translations": !slices.Contains(st.FailedBecause, "translations_invalid"),
		"cve-bundle":   programRecordsOK, // the stored records are re-matched every run
	}
	for id, ok := range in.avail {
		available[id] = available[id] || ok
	}
	// A KEV list with entries it could not read dropped those CVEs: it is still matched, but
	// resolves nothing it fed this run (Question 53, 3b second review M4). kev-records keeps its rule.
	if n := in.dropped["kev"]; n > 0 && in.avail["kev"] {
		available["kev"] = false
		st.Notes = append(st.Notes, fmt.Sprintf("kev: %d entries could not be read; nothing it fed resolves this run", n))
	}
	for id, ok := range repoAvailable {
		available[id] = ok
	}
	// An advisory's item resolves only when both lists were read whole: with one missing, or a Windows
	// name not understood, its absence shows nothing.
	available[match.MSProductsSource] = advisoriesRead && len(mc.Causes) == 0
	// An item still installed but not sent this run (it turned private, or its version stopped being
	// one token) was not checked, so its OSV findings cannot resolve (final review I2).
	sent, unsent := map[string]bool{}, map[string]bool{}
	for _, keys := range plan.Items {
		for _, k := range keys {
			sent[k] = true
		}
	}
	for _, it := range all {
		switch it.Kind {
		case inventory.KindPackage, inventory.KindMCPServer, inventory.KindClaudeCode, inventory.KindGoStdlib:
			if k := osv.ItemKey(it); !sent[k] {
				unsent[k] = true
			}
		}
	}
	chromium := match.BrowserFixVersions(all, in.brave)
	// installed: the items the read rule holds while they stay on this PC (a stand-in Store package
	// is never matched as its program, so it never holds one: Question 48).
	installed := map[string]bool{}
	for _, it := range all {
		switch {
		case it.Kind == inventory.KindWindows:
			installed["windows"] = true
		case (it.Kind == inventory.KindProgram || it.Kind == inventory.KindStoreApp) && it.Extra["sparse"] != "1":
			installed["program:"+translate.Key(it.Name, it.Publisher)] = true
		}
	}
	held := 0
	canResolve := func(r findings.Record) bool {
		if !readerOK[r.Reader] {
			return false
		}
		// A package's key is shared by every reader that can find it (a lockfile pin and a venv
		// install are one finding with one reader's name): it resolves only when every reader of
		// packages that ran this run was sound (final review C1; a missing project root clears
		// lockfiles here, so it holds python_envs' items too: I3). The scanner's own build lists Go
		// modules a project may also pin (self-check plan).
		if strings.HasPrefix(r.Item, "pkg:") {
			for _, rd := range []string{"lockfiles", "python_envs", "mcp_servers", "self_build"} {
				if ok, ran := readerOK[rd]; ran && !ok {
					return false
				}
			}
		}
		if !browserFixReached(chromium, r) {
			return false
		}
		for _, input := range r.Inputs {
			if !available[input] || input == "osv" && unsent[r.Item] ||
				input == "translations" && installed[r.Item] && !decided[r.Item] {
				return false
			}
		}
		if installed[r.Item] { // checked last, so the held count names only what this rule holds
			for _, input := range r.Inputs {
				if read, covered := readWhole[input]; covered && !read[r.Advisory] {
					held++
					return false
				}
			}
			// A KEV-path item whose record was given up: its KEV names may not be the entry's, so its
			// absence shows nothing (final review I2). A CVE KEV no longer lists is not held, and the
			// same record read whole from a bundle day still clears it.
			if slices.Contains(r.Inputs, "kev-records") && givenUp[r.Advisory] && !readWhole["cve-bundle"][r.Advisory] {
				held++
				return false
			}
		}
		return true
	}
	changes := m.store.Apply(now, found, canResolve)
	m.store.Prune(now)
	// The digest's news (milestone 4): this run's new mention, headline, notice and talks items wait
	// in the pending store, with the urgent items resolved since the last digest.
	m.pending.Add(outs, entries, now)
	m.pending.Resolved += changes.Resolved
	m.pending.Trim(now)
	if changes.Returned > 0 {
		st.Notes = append(st.Notes, fmt.Sprintf("%d finding(s) you set aside came back", changes.Returned))
	}
	if changes.AckEnded > 0 {
		st.Notes = append(st.Notes, fmt.Sprintf("%d urgent item(s) you acknowledged came back", changes.AckEnded))
	}
	if held > 0 {
		st.Notes = append(st.Notes, fmt.Sprintf("%d urgent item(s) held: what they came from was not read whole this run", held))
	}

	// EPSS (spec §6.4): once a day, the whole file; only the store's CVEs are kept. A file too short
	// is a shape change: the stored scores stand.
	epssPath := filepath.Join(p.State, "epss.csv.gz")
	var epssBody []byte
	epssFailed := false
	if age := now.Sub(m.ms.EPSS.FetchedAt); age < 0 || age >= epssEvery {
		var err error
		m.ms.EPSS, epssBody, err = records.FetchEPSS(ctx, d.Get, epssPath, m.ms.EPSS, now)
		if err != nil {
			epssFailed = true // counted by FetchEPSS
			st.Notes = append(st.Notes, "EPSS could not be fetched this run")
		}
	} else {
		epssBody, _ = os.ReadFile(epssPath)
	}
	scored := 0
	if epssBody != nil {
		scores, date, rows, err := advisory.ReadEPSS(epssBody, m.store.CVEs())
		if err != nil || rows < advisory.EPSSMinRows {
			st.Notes = append(st.Notes, "EPSS file unusable: too few rows")
			if !epssFailed {
				m.ms.EPSS.FailedRuns++
			}
		} else {
			if !epssFailed { // a usable file this run ends the streak; a failed fetch beside a stale one still counts
				m.ms.EPSS.FailedRuns = 0
			}
			m.store.Score(scores)
			m.ms.EPSS.ScoreDate, m.ms.EPSS.Rows = date, rows
			for _, r := range m.store {
				if r.EPSS != nil {
					scored++
				}
			}
		}
	}
	st.EPSS = &EPSSSummary{Rows: m.ms.EPSS.Rows, Scored: scored, FailedRuns: m.ms.EPSS.FailedRuns, ScoreDate: m.ms.EPSS.ScoreDate}
	// Newly opened urgent items owe a push (spec §7.5), only with an address and never in practice.
	m.pushAddr, m.pushState = delivery.PushAddress(d.Getenv)
	if m.pushState == "on" && !p.Practice {
		m.delivery.PendingPush += changes.Opened
	}
	if env.Settings.PopupUrgent && !p.Practice {
		m.delivery.Popups.owe(m.store, now)
	}

	// Status: counts and fixed codes only (spec §7.3).
	st.Findings = &FindingsSummary{Urgent: m.store.Count(findings.Urgent, now), AffectsYou: m.store.Count(findings.AffectsYou, now),
		Possibly: m.store.Count(findings.Possibly, now), New: changes.New, Escalated: changes.Escalated, Resolved: changes.Resolved}
	sum := osv.Summarize(plan, res)
	st.OSV = &sum
	st.Records = &RecordsSummary{KEVListed: bst.Listed, KEVStored: len(recs), KEVFetched: bst.Fetched, KEVPending: bst.Pending,
		KEVRateLimited: bst.RateLimited, KEVGivenUp: bst.GivenUp, MSRCQueued: mst.Queued, MSRCFetched: mst.Fetched, MSRCPending: mst.Pending,
		MSRCFailed: mst.Failed, MSRCStored: len(docs), MSRCListed: listed, MSAdvisories: len(in.msAdvisories), MSAdvisoryProducts: len(in.msProducts),
		GitHubRepos: ghStat.Repos, GitHubUpdated: ghStat.Updated, GitHubFailed: ghStat.Failed, GitHubStale: ghStat.Stale, GitHubNotGated: notGated,
		BundleDay: m.ms.BundleDay, BundleDaysRead: bundleRead, BundleKept: bundleKept, BundleFailedRuns: m.ms.BundleFailedRuns,
		BundleMissedDays: missed, BundleNotYet: bundleNotYet, ProgramRecords: len(m.programRecords)}
	if !in.avail["kev"] {
		st.Records.KEVListed, st.Records.KEVPending = 0, 0
	}
	st.UpdateCheck = &UpdateCheckSummary{Asked: len(ids), NotChecked: notAnswered, FailedRuns: m.ms.UpdateCheckFailedRuns}
	open, _ := m.store.Open(now)
	st.OpenUrgent = len(open)
	st.WatchAreas["sources"] = "fetched_and_matched"
	for _, c := range covs {
		m.examined += c.Examined
		if c.Area == match.AreaCodeDependencies && st.WatchAreas[c.Area] == "not_configured" {
			continue // no project root: 3a's state stands
		}
		st.WatchAreas[c.Area] = c.Status
		st.addCauses(c)
		for _, cause := range c.Causes {
			st.Notes = append(st.Notes, c.Area+": not fully checked ("+cause+")")
		}
		// Limits by design are counted notes, never a lowered area (Question 63): fixed codes and counts.
		for _, code := range slices.Sorted(maps.Keys(c.Limits)) {
			st.Notes = append(st.Notes, fmt.Sprintf("%s: %d checked in part by design (%s)", c.Area, c.Limits[code], code))
		}
	}
	m.delivery.LastMatched = now
	return m
}

// attempted reports whether the source was fetched this run.
func attempted(outs []sources.Outcome, id string) bool {
	for _, o := range outs {
		if o.Source.ID == id {
			return true
		}
	}
	return false
}

// parseInputs reads every match input: this run's body, else the cached one when the source's last
// state is examined. One whose body is missing or does not parse is unavailable this run, said in
// a fixed note (an exact source's ID names no installed product).
// browserFixReached: Chrome Releases keeps only its newest posts, and Edge's notes can drop a
// section, so a fix that left the page is not a fix on this machine. A record from either whose
// browser is still installed clears only when the browser's version (match.BrowserFixVersions) is
// known and at or above the record's fix (second review C1; milestone 3e, 3b second review M4).
// Any other record is not held here.
func browserFixReached(chromium map[string]string, r findings.Record) bool {
	v, installed := chromium[r.Item]
	if !installed || !slices.Contains(r.Inputs, "chrome-releases-stable") && !slices.Contains(r.Inputs, "edge-relnotes-security") {
		return true
	}
	c, ok := version.Dotted(v, r.Fixed)
	return ok && c >= 0
}

func parseInputs(outs []sources.Outcome, prevHealth map[string]sources.Health, cached func(string) ([]byte, bool), st *Status) matchInputsParsed {
	in := matchInputsParsed{avail: map[string]bool{}, lists: map[string]map[string]bool{}}
	for _, id := range matchInputs {
		body, ok := inputBody(id, outs, prevHealth, cached)
		if ok {
			ok = parseInput(id, body, &in)
		}
		in.avail[id] = ok
		if !ok {
			st.Notes = append(st.Notes, id+" could not be used for matching this run")
		}
	}
	return in
}

func inputBody(id string, outs []sources.Outcome, prevHealth map[string]sources.Health, cached func(string) ([]byte, bool)) ([]byte, bool) {
	for _, o := range outs {
		if o.Source.ID != id {
			continue
		}
		if o.Body != nil {
			return o.Body, true
		}
		if !o.Health.State.Examined() || cached == nil {
			return nil, false // attempted this run and failed: the list is not known to be current
		}
		return cached(id)
	}
	if cached == nil || !prevHealth[id].State.Examined() {
		return nil, false
	}
	return cached(id)
}

func parseInput(id string, body []byte, in *matchInputsParsed) bool {
	var err error
	n := 0
	switch id {
	case "kev":
		var bad int
		in.kev, bad, err = advisory.ParseKEV(body)
		n = len(in.kev)
		if bad > 0 {
			if in.dropped == nil {
				in.dropped = map[string]int{}
			}
			in.dropped[id] = bad
		}
	case "chrome-releases-stable":
		in.chrome, _, err = advisory.ParseChromeReleases(body)
		n = len(in.chrome)
	case "edge-relnotes-security":
		in.edge, _, err = advisory.ParseEdgeNotes(body)
		n = len(in.edge)
	case "brave-latest":
		in.brave, err = advisory.ParseBraveNotes(body)
		n = len(in.brave)
	case "vsmarketplace-removed":
		in.removed, err = advisory.ParseRemovedPackages(body)
		n = len(in.removed)
	case "chrome-mal-ids":
		in.lists[id], _, err = advisory.ParseExtensionList(body, "EXTID")
		n = len(in.lists[id])
	case "malext-sentry":
		in.lists[id], _, err = advisory.ParseExtensionList(body, "extension_id")
		n = len(in.lists[id])
	case nodeSource:
		in.node, _, err = advisory.ParseNodeIndex(body) // a short index is an error, never "nothing vulnerable"
		n = len(in.node)
	case match.MSAdvisoriesSource:
		in.msAdvisories, err = advisory.ParseMSAdvisories(body)
		n = len(in.msAdvisories)
	case match.MSProductsSource:
		in.msProducts, in.msNamed, err = advisory.ParseMSProducts(body)
		n = len(in.msProducts)
	}
	// Nothing usable is a page that changed shape, never "nothing to match" (final review I1).
	if err != nil || n == 0 {
		delete(in.lists, id)
		return false
	}
	return true
}

// deliverPush sends one push for the pending urgent items when the run matched and was not
// interrupted (spec §7.5): success clears the count, failure keeps it for the next run with a fixed
// note (never the error, which could name the push server). Every other run reports the state from
// the address and delivery.json as they stand. Status.Push: off, invalid, practice, sent, pending,
// idle.
func deliverPush(ctx context.Context, p paths.Paths, env Env, m *matchState, interrupted bool, st *Status, now time.Time) {
	if m == nil || interrupted {
		_, addrState := delivery.PushAddress(env.Match.Getenv)
		var d DeliveryState
		state.ReadJSON(filepath.Join(p.State, "delivery.json"), &d) // unreadable: nothing known to be pending
		switch {
		case p.Practice:
			st.Push = "practice"
		case addrState != "on":
			st.Push = addrState
		case d.PendingPush > 0:
			st.Push = "pending"
		default:
			st.Push = "idle"
		}
		st.PendingPush = st.Push == "pending"
		return
	}
	switch {
	case p.Practice:
		st.Push = "practice"
	case m.pushState != "on":
		st.Push = m.pushState
	case m.delivery.PendingPush == 0:
		st.Push = "idle"
	default:
		if err := delivery.Push(ctx, env.Match.Post, m.pushAddr, delivery.PushText(m.delivery.PendingPush)); err != nil {
			st.Push = "pending"
			st.Notes = append(st.Notes, "a push failed; it is retried every run")
		} else {
			m.delivery.PendingPush, m.delivery.LastPushed = 0, now
			st.Push = "sent"
		}
	}
	st.PendingPush = m.delivery.PendingPush > 0
}

// writeUrgent rewrites URGENT.md every run, offline ones included (spec §7.4): from this run's
// store when the match step decided and committed it, else from the store as it stands on disk. A
// store that could not be read is said so in the file, never shown as "nothing open".
func writeUrgent(p paths.Paths, m *matchState, committed bool, now time.Time, loc *time.Location, st *Status) error {
	var store findings.Store
	var last time.Time
	ok := true
	if m != nil && committed {
		store, ok, last = m.store, m.storeOK, m.delivery.LastMatched
	} else {
		found, err := state.ReadJSON(filepath.Join(p.State, "findings.json"), &store)
		ok = err == nil && !(found && store == nil)
		var d DeliveryState
		if _, err := state.ReadJSON(filepath.Join(p.State, "delivery.json"), &d); err == nil {
			last = d.LastMatched
		}
	}
	for k, r := range store {
		if r == nil {
			delete(store, k)
		}
	}
	open, acked := store.Open(now)
	st.OpenUrgent = len(open) // every run, offline ones included: /doctor reads it (final review I4)
	return delivery.WriteUrgent(p.Digest, delivery.UrgentMarkdown(now, open, acked, last, ok, loc))
}

// commit writes the match stores. Called only when the run was neither offline (the step did not
// run) nor interrupted by sleep.
// commit writes the match step's state files in a fixed order, stopping at the first error.
// delivery.json goes first: a write failing after it leaves the pending push to be retried (3b
// minor m10). The commit is ordered, not one unit: a failure part-way leaves the earlier files new.
func (m *matchState) commit() error {
	for _, f := range []struct {
		name string
		v    any
	}{
		{"delivery.json", m.delivery}, {"findings.json", m.store}, {"pending.json", m.pending}, {"digest.json", m.dg},
		{"cve-records.json", m.cves}, {"msrc-docs.json", m.msrc},
		{"osv-vulns.json", m.osvCache}, {"github-advisories.json", m.github}, {"program-records.json", m.programRecords}, {"match.json", m.ms},
	} {
		if err := state.WriteJSON(filepath.Join(m.p.State, f.name), f.v); err != nil {
			return err
		}
	}
	return nil
}

// FindingsSummary: records seen this run by tier, and this run's changes.
type FindingsSummary struct {
	Urgent     int `json:"urgent"`
	AffectsYou int `json:"affects_you"`
	Possibly   int `json:"possibly"`
	New        int `json:"new"`
	Escalated  int `json:"escalated"`
	Resolved   int `json:"resolved"`
}

// RecordsSummary counts the CVE-record backfill and the MSRC documents.
type RecordsSummary struct {
	KEVListed      int  `json:"kev_listed"`
	KEVStored      int  `json:"kev_stored"`
	KEVFetched     int  `json:"kev_fetched"`
	KEVPending     int  `json:"kev_pending"`
	KEVRateLimited bool `json:"kev_rate_limited"`
	KEVGivenUp     int  `json:"kev_given_up"` // listed CVEs whose record never parsed (Question 54)
	MSRCQueued     int  `json:"msrc_queued"`
	MSRCFetched    int  `json:"msrc_fetched"`
	MSRCPending    int  `json:"msrc_pending"`
	MSRCFailed     int  `json:"msrc_failed"`
	MSRCStored     int  `json:"msrc_stored"`
	MSRCListed     int  `json:"msrc_listed"` // stored, and still waiting for a first read
	// Microsoft's advisories read this run, and the Windows editions they name as affected.
	MSAdvisories       int `json:"ms_advisories"`
	MSAdvisoryProducts int `json:"ms_advisory_products"`
	// Milestone 3c: the GitHub repos' stored lists, the CVE List's daily bundle (BundleDay is the
	// last day read: a date) and the records it kept for watched programs.
	GitHubRepos      int    `json:"github_repos"`
	GitHubUpdated    int    `json:"github_updated"`
	GitHubFailed     int    `json:"github_failed"`
	GitHubStale      int    `json:"github_stale"`
	GitHubNotGated   int    `json:"github_not_gated"`
	BundleDay        string `json:"bundle_day,omitempty"`
	BundleDaysRead   int    `json:"bundle_days_read"`
	BundleKept       int    `json:"bundle_kept"`
	BundleFailedRuns int    `json:"bundle_failed_runs"`
	BundleMissedDays int    `json:"bundle_missed_days"`
	BundleNotYet     bool   `json:"bundle_not_yet"`
	ProgramRecords   int    `json:"program_records"`
}

// UpdateCheckSummary counts the Chrome update-check; FailedRuns is the runs in a row it left an ID
// unanswered (3b Deviation 16: /doctor fails at 4).
type UpdateCheckSummary struct {
	Asked      int `json:"asked"`
	NotChecked int `json:"not_checked"`
	FailedRuns int `json:"failed_runs"`
}

// EPSSSummary counts the EPSS file read this run (it orders items within a tier, never decides one).
type EPSSSummary struct {
	Rows       int    `json:"rows"`
	Scored     int    `json:"scored"`
	FailedRuns int    `json:"failed_runs"`
	ScoreDate  string `json:"score_date,omitempty"`
}

// MatchState is state\match.json: the bundle's day cursor, the failure streaks and the EPSS file's
// validators, kept between runs.
type MatchState struct {
	BundleDay             string            `json:"bundle_day,omitempty"`
	BundleFailedRuns      int               `json:"bundle_failed_runs"`
	UpdateCheckFailedRuns int               `json:"update_check_failed_runs"`
	EPSS                  records.EPSSState `json:"epss"`
	// WatchedKeys are the translation entries watched at the last commit, sorted (Question 47): a
	// key not among them is newly watched, and the bundle's last days are read again for it. Stored
	// as [] when nothing is watched, so null (a match.json from before milestone 3d) means unknown.
	WatchedKeys []string `json:"watched_keys"`
}

// storeBundleDay puts one bundle day's records into the store. A day that is read again is older than some
// of what is stored, and never replaces a record of a later day (2026-12-25).
func storeBundleDay(recs map[string]match.ProgramRecord, day string, kept map[string]advisory.CVERecord, rejected []string, now time.Time) {
	for id, r := range kept {
		if recs[id].Day <= day {
			recs[id] = match.ProgramRecord{Record: r, Seen: now, Day: day}
		}
	}
	// A kept record later REJECTED is replaced, never deleted: Records reads it and finds
	// nothing, so its item resolves under the read rule (3c minor M2).
	for _, id := range rejected {
		if old, ok := recs[id]; ok && old.Day <= day {
			recs[id] = match.ProgramRecord{Record: advisory.CVERecord{ID: id, State: "REJECTED"}, Seen: now, Day: day}
		}
	}
}
