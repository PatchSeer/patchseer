package runner

import (
	"slices"
	"testing"

	"github.com/patchseer/patchseer/internal/match"
	"github.com/patchseer/patchseer/internal/sources"
)

// The page a run writes and the page `report` writes later must be told the same counts.
func TestScanViewCarriesEverySourceAndTheRecordsStillToRead(t *testing.T) {
	st := Status{Outcome: "ok", Sources: &sources.Summary{Due: 15, Examined: 15, NotDue: 25, NotDueFailing: 1},
		Records:    &RecordsSummary{KEVListed: 1826, KEVPending: 1426},
		WatchAreas: map[string]string{"programs": "not_fully_checked"}}
	sc := scanView(st)
	if sc.SourcesNotDue != 25 || sc.NotDueFailing != 1 || sc.NotDueUnknown || sc.RecordsListed != 1826 || sc.RecordsPending != 1426 {
		t.Fatalf("scan view = %+v", sc)
	}
	st.WatchAreas["programs"] = "not_present"
	if sc := scanView(st); sc.RecordsPending != 0 {
		t.Fatalf("no watched program: %d records pending on the page, want 0", sc.RecordsPending)
	}
}

func TestScanViewCarriesWhichSourcesDecideAndWhatWasNotChecked(t *testing.T) {
	st := Status{Outcome: "ok", Sources: &sources.Summary{Due: 2, Examined: 1, Failed: 1, DecidingUnchecked: 1},
		UnfinishedAreas: []string{"programs"}, NotCheckedHere: []string{"project_root_missing"}}
	sc := scanView(st)
	if !sc.DecidingKnown || sc.DecidingUnchecked != 1 || !slices.Equal(sc.UnfinishedAreas, st.UnfinishedAreas) || !slices.Equal(sc.NotCheckedHere, st.NotCheckedHere) {
		t.Fatalf("scan view = %+v", sc)
	}
}

func TestCausesAreSortedByWhatTheyMean(t *testing.T) {
	var st Status
	for _, c := range []match.Coverage{
		{Area: "browsers", Causes: []string{"browser_channel_not_stable"}},
		{Area: "code_dependencies", Causes: []string{"osv_not_checked", "project_root_missing"}},
		{Area: "ai_tooling", Causes: []string{"project_root_missing"}},
		{Area: "programs", Causes: []string{"kev_records_pending"}}, // has its own line on the page
		{Area: "windows"},
	} {
		st.addCauses(c)
	}
	if !slices.Equal(st.UnfinishedAreas, []string{"code_dependencies"}) || !slices.Equal(st.NotCheckedHere, []string{"browser_channel_not_stable", "project_root_missing"}) {
		t.Fatalf("unfinished %q, not here %q", st.UnfinishedAreas, st.NotCheckedHere)
	}
}
