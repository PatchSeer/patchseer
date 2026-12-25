package match

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/patchseer/patchseer/internal/advisory"
	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/inventory"
)

func TestExtensionsChannelReadersListsOnly(t *testing.T) { // Review Focus 5; spec §2.3 stable Chrome only
	id := strings.Repeat("a", 32)
	ext := inventory.Item{Kind: inventory.KindBrowserExt, Name: "X", ID: id, Version: "1.0", Extra: map[string]string{"browser": "chrome_beta", "channel": "beta", "store": "chrome_web_store"}}
	verdicts := map[string]advisory.ExtensionVerdict{id: {Malware: true}}
	found, cov := Extensions(map[string][]inventory.Item{"chrome_beta": {ext}}, map[string]map[string]bool{"chrome-mal-ids": {}, "malext-sentry": {}}, verdicts)
	if len(found) != 0 || cov.Limits["channel_lists_only"] != 1 || cov.Status != StatusChecked {
		t.Fatalf("a channel profile's extension never gets an update-check verdict: %+v %+v", found, cov)
	}
	found, _ = Extensions(map[string][]inventory.Item{"chrome_beta": {ext}}, map[string]map[string]bool{"chrome-mal-ids": {id: true}, "malext-sentry": {}}, nil)
	if len(found) != 1 || found[0].Tier != findings.Urgent {
		t.Fatalf("the lists still apply: %+v", found)
	}
}

func TestExtensionsNameBraveAndOtherStoreCauses(t *testing.T) { // 3b minor m9
	id := strings.Repeat("b", 32)
	lists := map[string]map[string]bool{"chrome-mal-ids": {}, "malext-sentry": {}}
	brave := inventory.Item{Kind: inventory.KindBrowserExt, ID: id, Extra: map[string]string{"browser": "brave", "store": "chrome_web_store"}}
	other := inventory.Item{Kind: inventory.KindBrowserExt, ID: id, Extra: map[string]string{"browser": "edge", "store": "other"}}
	if _, cov := Extensions(map[string][]inventory.Item{"brave": {brave}}, lists, nil); cov.Limits["brave_lists_only"] != 1 || len(cov.Causes) != 0 {
		t.Fatalf("%+v", cov)
	}
	if _, cov := Extensions(map[string][]inventory.Item{"edge": {other}}, lists, nil); cov.Limits["other_store_lists_only"] != 1 || len(cov.Causes) != 0 {
		t.Fatalf("%+v", cov)
	}
}

func ext(id, store string) inventory.Item {
	return inventory.Item{Kind: inventory.KindBrowserExt, ID: id, Name: "Ext " + id[:4], Extra: map[string]string{"store": store}}
}

func TestExtensions(t *testing.T) {
	a, b, c, d, e := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32), strings.Repeat("d", 32), strings.Repeat("e", 32)
	byReader := map[string][]inventory.Item{
		"chrome": {ext(a, "chrome_web_store"), ext(b, "chrome_web_store"), ext(c, "chrome_web_store"), ext(d, "unpacked")},
		"brave":  {ext(a, "chrome_web_store")},
		"edge":   {ext(e, "edge_addons")},
	}
	lists := map[string]map[string]bool{"chrome-mal-ids": {a: true}, "malext-sentry": {}}
	verdicts := map[string]advisory.ExtensionVerdict{
		a: {ID: a, AppStatus: "ok"},
		b: {ID: b, AppStatus: "ok", UpdateStatus: "noupdate", PolicyViolation: true},
		// c: asked, absent from the answer
	}
	got, cov := Extensions(byReader, lists, verdicts)
	m := byAdvisory(got)
	if m["chrome-mal-ids:"+a+"|ext:chrome:"+a].Tier != findings.Urgent || m["chrome-mal-ids:"+a+"|ext:brave:"+a].Tier != findings.Urgent {
		t.Fatalf("a listed ID is urgent in every browser: %v", m)
	}
	if m["update-check:"+b+"|ext:chrome:"+b].Tier != findings.Urgent {
		t.Fatalf("a policy-violation flag is urgent")
	}
	// One failure this run, update_check_not_answered; three limits by design (milestone 3e, Question
	// 63): unpacked_no_store_verdict, edge_store_lists_only and brave_lists_only (3b minor m9).
	limits := map[string]int{"unpacked_no_store_verdict": 1, "edge_store_lists_only": 1, "brave_lists_only": 1}
	if len(got) != 3 || cov.Status != "not_fully_checked" || !slices.Equal(cov.Causes, []string{"update_check_not_answered"}) || !maps.Equal(cov.Limits, limits) {
		t.Fatalf("%d findings, %+v", len(got), cov)
	}
	verdicts[c] = advisory.ExtensionVerdict{ID: c, AppStatus: "error-unknownApplication"}
	got, _ = Extensions(byReader, lists, verdicts)
	if f := byAdvisory(got)["update-check:"+c+"|ext:chrome:"+c]; f.Tier != findings.Possibly || f.Reason != findings.ReasonRemovedFromStore {
		t.Fatalf("Question 9: gone from the store without a flag is possibly: %+v", f)
	}
}

// Build ruling: a list the run did not have (absent from lists) leaves the area not fully checked.
func TestExtensionsMissingListIsACause(t *testing.T) {
	_, cov := Extensions(map[string][]inventory.Item{"brave": {ext(strings.Repeat("a", 32), "chrome_web_store")}},
		map[string]map[string]bool{"chrome-mal-ids": {}}, nil)
	// the Brave extension also says it has no store verdict (milestone 3d, 3b minor m9): a limit (3e)
	if cov.Status != "not_fully_checked" || !slices.Equal(cov.Causes, []string{"extension_list_missing"}) || cov.Limits["brave_lists_only"] != 1 {
		t.Fatalf("%+v", cov)
	}
}

// Milestone 3e, Task 12 (Question 63; found by 3d's Task 21 real run): the last extension read used to
// decide the area's status. The real run's shape, in the matcher's sorted reader order: a limit read
// first (brave), the failure in the middle (chrome's unanswered update-check), limits read after it
// (edge's store and an unpacked one). A failure this run lowers the area whatever the order; a limit
// is a counted note that never does.
func TestExtensionsFailureLowersTheAreaInAnyOrder(t *testing.T) {
	a, b, c, d := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32), strings.Repeat("d", 32)
	byReader := map[string][]inventory.Item{
		"brave":  {ext(a, "chrome_web_store")},
		"chrome": {ext(b, "chrome_web_store")},
		"edge":   {ext(c, "edge_addons"), ext(d, "unpacked")},
	}
	lists := map[string]map[string]bool{"chrome-mal-ids": {}, "malext-sentry": {}}
	limits := map[string]int{"brave_lists_only": 1, "edge_store_lists_only": 1, "unpacked_no_store_verdict": 1}
	_, cov := Extensions(byReader, lists, nil)
	if cov.Status != StatusNotFullyChecked || !slices.Equal(cov.Causes, []string{"update_check_not_answered"}) || !maps.Equal(cov.Limits, limits) {
		t.Fatalf("update-check unanswered: %+v", cov)
	}
	_, cov = Extensions(byReader, lists, map[string]advisory.ExtensionVerdict{b: {ID: b, AppStatus: "ok"}})
	if cov.Status != StatusChecked || len(cov.Causes) != 0 || !maps.Equal(cov.Limits, limits) {
		t.Fatalf("update-check answered: %+v", cov)
	}
}

// Milestone 3e, Task 12 (3d minor M4): an Edge channel profile's Edge Add-ons extension, and a stable
// Edge's Chrome Web Store one, each name why they are checked by the lists only.
func TestEdgeExtensionsAlwaysNameTheirLimit(t *testing.T) {
	e, f := strings.Repeat("e", 32), strings.Repeat("f", 32)
	byReader := map[string][]inventory.Item{"edge_beta": {ext(e, "edge_addons")}, "edge": {ext(f, "chrome_web_store")}}
	_, cov := Extensions(byReader, map[string]map[string]bool{"chrome-mal-ids": {}, "malext-sentry": {}}, nil)
	if want := map[string]int{"edge_store_lists_only": 1, "edge_chrome_store_lists_only": 1}; !maps.Equal(cov.Limits, want) || cov.Status != StatusChecked || len(cov.Causes) != 0 {
		t.Fatalf("%+v", cov)
	}
}

func TestVSCodeRemovedPackages(t *testing.T) {
	removed := []advisory.RemovedExtension{{ID: "evil.ext", Type: "Malware", Malicious: true}, {ID: "old.ext", Type: "Deprecated"}}
	items := []inventory.Item{{Kind: inventory.KindVSCodeExt, ID: "Evil.Ext"}, {Kind: inventory.KindVSCodeExt, ID: "old.ext"}, {Kind: inventory.KindVSCodeExt, ID: "fine.ext"}}
	got, cov := VSCode(items, removed)
	m := byAdvisory(got)
	if m["vsmarketplace-removed:evil.ext|vscode:evil.ext"].Tier != findings.Urgent || m["vsmarketplace-removed:old.ext|vscode:old.ext"].Tier != findings.AffectsYou || len(got) != 2 {
		t.Fatalf("%+v", got)
	}
	if cov.Examined != 3 || cov.Status != "checked" {
		t.Fatalf("%+v", cov)
	}
	if _, cov := VSCode(items, nil); cov.Status != "not_fully_checked" || cov.Causes[0] != "removed_list_empty" {
		t.Fatalf("an empty RemovedPackages list (2207 rows on 2026-10-15) means it was not read: %+v", cov)
	}
}
