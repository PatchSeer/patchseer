package match

import (
	"maps"
	"reflect"
	"testing"
)

// Milestone 3e, Task 12 (Question 63): limits by design are summed per area and never change status.
func TestMergeCoverageSumsLimits(t *testing.T) {
	got := MergeCoverage([]Coverage{
		{Area: AreaBrowserExtensions, Status: StatusChecked, Limits: map[string]int{"a": 1}},
		{Area: AreaBrowserExtensions, Status: StatusChecked, Limits: map[string]int{"a": 2, "b": 1}},
	})
	if len(got) != 1 || got[0].Status != StatusChecked || !maps.Equal(got[0].Limits, map[string]int{"a": 3, "b": 1}) {
		t.Fatalf("%+v", got)
	}
}

func TestMergeCoverage(t *testing.T) {
	got := MergeCoverage([]Coverage{
		{Area: AreaPrograms, Status: StatusChecked, Examined: 3},
		{Area: AreaAITooling, Status: StatusNotPresent},
		{Area: AreaPrograms, Status: StatusNotFullyChecked, Causes: []string{"kev_records_pending"}, Examined: 2},
		{Area: AreaPrograms, Status: StatusNotPresent, Causes: []string{"gate_undecided", "kev_records_pending"}},
	})
	want := []Coverage{
		{Area: AreaAITooling, Status: StatusNotPresent},
		{Area: AreaPrograms, Status: StatusNotFullyChecked, Causes: []string{"gate_undecided", "kev_records_pending"}, Examined: 5},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v", got)
	}
	if got := MergeCoverage([]Coverage{{Area: AreaPrograms, Status: StatusNotPresent}, {Area: AreaPrograms, Status: StatusChecked}}); got[0].Status != StatusChecked {
		t.Fatalf("checked beats not present: %+v", got)
	}
	// A later matcher's "checked" never hides an earlier one's gap (whatever order the runner calls them in).
	if got := MergeCoverage([]Coverage{{Area: AreaPrograms, Status: StatusNotFullyChecked, Causes: []string{"gate_undecided"}}, {Area: AreaPrograms, Status: StatusChecked}}); got[0].Status != StatusNotFullyChecked {
		t.Fatalf("not fully checked beats a later checked: %+v", got)
	}
}
