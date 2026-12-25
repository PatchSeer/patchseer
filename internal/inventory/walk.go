package inventory

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// walkProjects walks every project root that exists, by the rules the lockfile walk has always
// kept: a path that cannot be read is counted ("unreadable path") and skipped, a link or junction
// is counted ("link not followed") and never followed, a folder deeper than maxWalkDepth is
// skipped, and ctx is honoured. Every other entry below a root (files and folders, never the root
// itself) is passed to visit, which may return fs.SkipDir. present is true when any root exists.
func walkProjects(ctx context.Context, roots []string, skipped map[string]int,
	visit func(path, rel, root string, d fs.DirEntry) error) (present bool, err error) {
	for _, root := range roots {
		if fi, err := os.Stat(root); err != nil || !fi.IsDir() {
			continue
		}
		present = true
		// fs.WalkDir over os.DirFS stats the root through a link (the folder the user named may be a
		// junction) but types every entry below it without following links. filepath.WalkDir Lstats
		// the root, so a junction root read nothing (3a final review, Important 1).
		err := fs.WalkDir(os.DirFS(root), ".", func(rel string, d fs.DirEntry, err error) error {
			if err != nil {
				skipped["unreadable path"]++
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			info, ierr := d.Info()
			if ierr != nil {
				skipped["unreadable path"]++
				return nil
			}
			if info.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 { // symlinks and junctions
				skipped["link not followed"]++
				if d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if rel == "." {
				return nil
			}
			if d.IsDir() && strings.Count(rel, "/")+1 > maxWalkDepth {
				return fs.SkipDir
			}
			return visit(filepath.Join(root, filepath.FromSlash(rel)), rel, root, d)
		})
		if err != nil {
			return present, err
		}
	}
	return present, nil
}

// graftFolder: a folder named graft is skipped only when it holds Graft's INDEX.md (Question 29),
// so a stranger's own folder named graft is read.
func graftFolder(path string, d fs.DirEntry) bool {
	if d.Name() != "graft" {
		return false
	}
	fi, err := os.Lstat(filepath.Join(path, graftIndex))
	return err == nil && fi.Mode().IsRegular()
}
