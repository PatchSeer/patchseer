package match

import (
	"slices"
	"testing"

	"github.com/patchseer/patchseer/internal/advisory"
	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/translate"
)

// Second review I7: a finding made through the translation list names the list as an input, so it
// clears only on a run whose list loaded (browser findings, which share the reader, do not).
func TestProgramFindingsNameTheTranslationList(t *testing.T) {
	f := programFinding(translate.Entry{Key: "x|p"}, inventory.Item{Kind: inventory.KindProgram, Name: "X"},
		advisory.KEVEntry{CVE: "CVE-2026-1001"}, advisory.Affected, "1.1", false)
	if !slices.Contains(f.Inputs, "translations") {
		t.Fatalf("inputs %v: the translation list is missing", f.Inputs)
	}
}
