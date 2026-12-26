package delivery

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

// Retention (spec §7.6, Question 70): the only digest files the scanner deletes. A plain file named
// exactly YYYY-MM-DD.md that PatchSeer wrote (Ours), whose name's date is more than 90 days before today, inside the digest
// folder, which must itself be a plain folder; never through a link, never recursive.
const digestKeepDays = 90

var digestFileName = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}\.md$`)

// PruneDigests deletes the old digests in dir; today is the local day (the caller passes
// now.In(loc)). skipped says why nothing was looked at, when it was not.
func PruneDigests(dir string, today time.Time) (deleted int, skipped string) {
	return pruneDigests(dir, today, os.Lstat, os.ReadDir, os.Remove, OursAt)
}

func pruneDigests(dir string, today time.Time, lstat func(string) (fs.FileInfo, error), readDir func(string) ([]fs.DirEntry, error), remove func(string) error, ours func(string) bool) (int, string) {
	info, err := lstat(dir)
	if err != nil || !info.IsDir() || info.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
		return 0, "digest folder is a link or not a folder: retention skipped"
	}
	entries, err := readDir(dir)
	if err != nil {
		return 0, "digest folder could not be listed"
	}
	cutoff := time.Date(today.Year(), today.Month(), today.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, -digestKeepDays)
	deleted := 0
	for _, e := range entries {
		name := e.Name()
		if !digestFileName.MatchString(name) {
			continue
		}
		path := filepath.Join(dir, name)
		fi, err := lstat(path)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		day, err := time.Parse(time.DateOnly, name[:10]) // the name matched digestFileName
		if err != nil || !day.Before(cutoff) {           // a file dated exactly 90 days ago stays
			continue
		}
		if ours(path) && remove(path) == nil {
			deleted++
		}
	}
	return deleted, ""
}
