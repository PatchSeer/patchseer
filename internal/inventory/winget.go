package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/patchseer/patchseer/internal/legacy"
)

const (
	wingetExportName = "winget-export.json"
	// wingetStaleAfter is far past the longest a run holds its folder (two tries of the 60 s command
	// timeout, then one read): an older folder was left by a run that was killed.
	wingetStaleAfter = 10 * time.Minute
)

// wingetPrefix is the temp-folder prefix for winget's export.
const wingetPrefix = "patchseer-winget-"

// wingetFolderName is exactly what os.MkdirTemp makes from wingetPrefix, or made from the old
// prefix before the rename (a run killed then left one): the prefix and a decimal number.
var wingetFolderName = regexp.MustCompile(`^(` + regexp.QuoteMeta(wingetPrefix) + `|` + regexp.QuoteMeta(legacy.WingetPrefix) + `)[0-9]+$`)

type Winget struct {
	Run          commandRunner
	LocalAppData string
	// TempDir is where a private patchseer-winget-* folder is made for the export, then
	// removed. It must be a temp folder: winget is a packaged app, and Windows hides other apps'
	// AppData\Local folders (our state folder included) from it (0x80070003, 2026-10-14).
	TempDir string
	// SystemRoot locates Windows PowerShell, asked whether App Installer (winget's package) is
	// installed when winget.exe is missing (Question 44). Empty: the check is not made, and a
	// missing winget.exe is a failure as before.
	SystemRoot string
}

func (Winget) Name() string { return "winget" }

// appInstallerCommand counts the App Installer packages: a read, run only when winget.exe is missing.
const appInstallerCommand = "(Get-AppxPackage Microsoft.DesktopAppInstaller | Measure-Object).Count"

var packageCount = regexp.MustCompile(`^[0-9]+$`)

// wingetMissing decides a missing winget.exe (spec §4.1 as amended by Question 44): a tool that is
// not installed at all is not_present; a tool installed but unusable is a named failure.
func (w Winget) wingetMissing(ctx context.Context, res Result) Result {
	if w.SystemRoot == "" {
		res.Err = `winget not found (looked in %LOCALAPPDATA%\Microsoft\WindowsApps)`
		return res
	}
	ps := filepath.Join(w.SystemRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	out, err := w.Run(ctx, ps, "-NoProfile", "-NonInteractive", "-Command", appInstallerCommand)
	answer := strings.TrimSpace(string(out))
	switch {
	case err != nil:
		res.Err = "winget not found, and whether App Installer is installed could not be checked: " + err.Error()
	case !packageCount.MatchString(answer):
		res.Err = "winget not found, and whether App Installer is installed could not be checked: the answer was not a count"
	case answer == "0":
		res.Present = false
		res.Skipped["winget not installed"] = 1
	default:
		res.Err = "winget is installed (App Installer present) but winget.exe is missing from WindowsApps: its app execution alias may be off"
	}
	return res
}

// Read asks winget for installed packages WITH versions. It never passes an accept-agreements
// flag: accepting terms is the user's decision, so a winget that needs one is a named failure.
func (w Winget) Read(ctx context.Context) Result {
	res := newResult("winget")
	// First, so a killed run's export goes even when winget has since been removed.
	if n := sweepStaleWingetFolders(w.TempDir, time.Now()); n > 0 {
		res.Skipped["stale winget export folder removed"] = n
	}
	exe := filepath.Join(w.LocalAppData, "Microsoft", "WindowsApps", "winget.exe")
	if _, err := os.Stat(exe); err != nil {
		return w.wingetMissing(ctx, res)
	}
	dir, err := os.MkdirTemp(w.TempDir, wingetPrefix)
	if err != nil {
		res.Err = "could not make a temp folder for winget's export: " + osCause(err).Error()
		return res
	}
	defer os.RemoveAll(dir) // the export lists installed software: never left behind
	out := filepath.Join(dir, wingetExportName)
	args := []string{"export", "--output", out, "--include-versions", "--disable-interactivity"}
	_, runErr := w.Run(ctx, exe, args...)
	retried := false
	if errors.Is(runErr, errCommandTimedOut) && !wholeJSONFile(out) {
		// A stale source can take most of the limit to refresh before the export starts (2026-10-27:
		// 53 s, then stopped at 60 s). The refresh survives the stop, so one more try is usually
		// quick. The stopped try may have half written its file: it goes first, never read.
		if err := os.Remove(out); err != nil && !errors.Is(err, fs.ErrNotExist) {
			res.Err = "winget export timed out, and its half-written file could not be removed: " + osCause(err).Error()
			return res
		}
		res.Skipped["winget timed out once and was tried again"]++
		retried = true
		_, runErr = w.Run(ctx, exe, args...)
	}
	if retried && errors.Is(runErr, errCommandTimedOut) {
		res.Err = "winget export timed out twice (" + runErr.Error() + "). Its package source can take most of a minute to refresh: run `winget list` once yourself, and the next run should be quick."
		return res
	}
	b, err := os.ReadFile(out)
	if errors.Is(err, fs.ErrNotExist) {
		detail := ""
		if runErr != nil {
			detail = " (" + runErr.Error() + ")"
		}
		if retried {
			res.Err = "winget export timed out, then its second try wrote no file" + detail
			return res
		}
		res.Err = "winget export wrote no file" + detail + ". If winget wants a source agreement accepted, run `winget list` once yourself."
		return res
	}
	if err != nil {
		res.Err = "read winget export: " + osCause(err).Error()
		return res
	}
	switch {
	case errors.Is(runErr, errCommandTimedOut):
		res.Skipped["winget timed out after writing its export"]++
	case runErr != nil:
		res.Skipped["winget exited non-zero but wrote its export"]++
	}
	return parseWingetExport(b, res)
}

// wholeJSONFile reports whether path holds one complete JSON document. A file cut off mid-write
// never does, so a try stopped after it wrote its whole export can still be read (a winget that
// hangs on exit), as it was before the retry existed.
func wholeJSONFile(path string) bool {
	b, err := os.ReadFile(path)
	return err == nil && json.Valid(b)
}

// sweepStaleWingetFolders removes the export folders that killed runs left in tempDir, and
// returns how many it removed. It deletes only a plain folder (a symlink or junction is never
// followed) named exactly as os.MkdirTemp names ours, untouched for more than 10 minutes, and
// holding nothing but winget-export.json; it deletes that one file and then the empty folder,
// never recursively. A tempDir it cannot list holds nothing to sweep.
func sweepStaleWingetFolders(tempDir string, now time.Time) int {
	entries, err := os.ReadDir(tempDir)
	if err != nil {
		return 0
	}
	removed := 0
	for _, e := range entries {
		if !e.IsDir() || !wingetFolderName.MatchString(e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil || now.Sub(info.ModTime()) <= wingetStaleAfter {
			continue // a run may still be using it
		}
		dir := filepath.Join(tempDir, e.Name())
		inside, err := os.ReadDir(dir)
		if err != nil || len(inside) > 1 || (len(inside) == 1 && inside[0].Name() != wingetExportName) {
			continue // it holds something this program did not put there
		}
		os.Remove(filepath.Join(dir, wingetExportName)) // absent from an empty folder: nothing to do
		if os.Remove(dir) == nil {                      // fails if anything appeared meanwhile
			removed++
		}
	}
	return removed
}

func parseWingetExport(b []byte, res Result) Result {
	var doc struct {
		Sources []struct {
			Packages []struct {
				PackageIdentifier string `json:"PackageIdentifier"`
				Version           string `json:"Version"`
			} `json:"Packages"`
			SourceDetails struct {
				Name string `json:"Name"`
			} `json:"SourceDetails"`
		} `json:"Sources"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		res.Err = "winget export unreadable: " + err.Error()
		return res
	}
	for _, s := range doc.Sources {
		for _, p := range s.Packages {
			res.Count++
			id, c1 := cleanText(p.PackageIdentifier)
			ver, c2 := cleanText(p.Version)
			src, c3 := cleanText(s.SourceDetails.Name)
			extra := map[string]string{"source": src}
			if c1 || c2 || c3 {
				extra["hidden_text_removed"] = "1"
			}
			res.Items = append(res.Items, Item{Kind: KindWingetPackage, Name: id, ID: id, Version: ver, Source: "winget", Extra: extra})
		}
	}
	return res
}
