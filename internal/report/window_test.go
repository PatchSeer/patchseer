package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const hiddenHadWindow = "The last scheduled scan showed a window, although settings.json asks for it hidden."

// The installer milestone, Task 2: a hidden task whose run had a window is said plainly at the
// page's top; nothing is said when the window was wanted, absent, or not known.
func TestReportSaysWhenAHiddenRunHadAWindow(t *testing.T) {
	in := base()
	in.Scan.Window, in.Scan.WindowWanted = "visible", "hidden"
	html := render(t, in)
	mustContain(t, html, hiddenHadWindow)
	if i, j := strings.Index(html, hiddenHadWindow), strings.Index(html, `id="fix-now"`); i < 0 || j < 0 || i > j {
		t.Fatal("the window line must come before the findings")
	}
	for _, c := range [][2]string{{"visible", "visible"}, {"none", "hidden"}, {"unknown", "hidden"}, {"", ""}} {
		in := base()
		in.Scan.Window, in.Scan.WindowWanted = c[0], c[1]
		mustNot(t, render(t, in), hiddenHadWindow)
	}
	in = base()
	in.Scan.LaunchedBy = "hand"
	in.Scan.Window, in.Scan.WindowWanted = "visible", "hidden"
	mustNot(t, render(t, in), hiddenHadWindow)
}

// The page written by `patchseer report` reads the same two fields from status.json.
func TestLoadReadsTheWindow(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "status.json"), []byte(`{"schema":"patchseer-status@1","outcome":"ok","launched_by":"schedule","window":"visible","window_wanted":"hidden"}`), 0o600)
	in := Load(dir)
	if in.Scan == nil || in.Scan.Window != "visible" || in.Scan.WindowWanted != "hidden" {
		t.Fatalf("scan %+v", in.Scan)
	}
}
