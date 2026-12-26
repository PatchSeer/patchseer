package runner

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/inventory"
)

// status.json counts the unchecked programs and never names them (spec §7.3); the page names them.
func TestStatusHoldsNoProgramNames(t *testing.T) {
	p := setup(t)
	rd := []inventory.Reader{fakeReader{inventory.Result{Reader: "programs", Present: true, Count: 2, Items: []inventory.Item{prog("Zebra Tool"), prog("Yak Tool")}}}}
	st, err := Run(context.Background(), p, rd, fixedClock(time.Second, time.Second), "test")
	if err != nil {
		t.Fatal(err)
	}
	sc := scanView(st)
	if !sc.ProgramsKnown || sc.ProgramsUnchecked != 2 || sc.ProgramsChecked != 0 {
		t.Errorf("the page's view of this run: %+v", sc)
	}
	b, err := os.ReadFile(filepath.Join(p.State, "status.json"))
	if err != nil || !strings.Contains(string(b), `"news_only"`) || strings.Contains(string(b), "Zebra") || strings.Contains(string(b), "zebra") {
		t.Errorf("status.json (err %v): %s", err, b)
	}
	page, err := os.ReadFile(filepath.Join(p.Digest, "report.html"))
	if err != nil || !strings.Contains(string(page), "Zebra Tool") || !strings.Contains(string(page), "Yak Tool") {
		t.Errorf("the page does not name the unchecked programs (err %v)", err)
	}
}

// Both ways of filling a Scan say the same about readers and areas.
func TestScanViewCarriesUnreadAndAreas(t *testing.T) {
	sc := scanView(Status{Readers: []inventory.Verdict{{Reader: "lockfiles", Status: "ok", Unread: 3}},
		WatchAreas: map[string]string{"windows": "checked", "browsers": "not_fully_checked"}})
	if len(sc.Readers) != 1 || sc.Readers[0].Unread != 3 || !sc.WindowsChecked || sc.BrowsersChecked {
		t.Errorf("scan = %+v", sc)
	}
}
