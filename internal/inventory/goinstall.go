package inventory

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"strings"
)

// GoInstall reads the version of each Go installed on this PC from its VERSION file: the folder
// GOROOT names, then the machine-wide default <ProgramFiles>\Go, then the per-user default
// <LocalAppData>\Programs\Go. Each one found is a go_stdlib item, keyed by its folder, so two Gos
// at different versions do not hide each other. Only the version leaves the PC (to OSV); the folder
// stays on the local page. A folder on a network share is never opened (Question 57).
type GoInstall struct {
	GOROOT, ProgramFiles, LocalAppData string
	ReadFile                           func(string) ([]byte, error)
}

func (GoInstall) Name() string { return "go_install" }

// maxGoVersionFile bounds a VERSION file: Go's own is two short lines.
const maxGoVersionFile = 4 << 10

func (g GoInstall) Read(ctx context.Context) Result {
	res := newResult("go_install")
	var roots []string
	if g.GOROOT != "" {
		roots = append(roots, g.GOROOT)
	}
	if g.ProgramFiles != "" {
		roots = append(roots, filepath.Join(g.ProgramFiles, "Go"))
	}
	if g.LocalAppData != "" {
		roots = append(roots, filepath.Join(g.LocalAppData, "Programs", "Go"))
	}
	read := readLocal(g.ReadFile)
	seen := map[string]bool{}
	found := false
	for _, root := range roots {
		root = filepath.Clean(root)
		if k := strings.ToLower(root); seen[k] {
			continue
		} else {
			seen[k] = true
		}
		b, err := read(filepath.Join(root, "VERSION"))
		switch {
		case errors.Is(err, errRemote):
			found = true
			res.Unread++
			continue
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			found = true
			res.Err = "Go VERSION file unreadable: " + osCause(err).Error()
			continue
		}
		found = true
		first, _, _ := strings.Cut(string(b), "\n")
		v, ok := StdlibVersion(strings.TrimSpace(first))
		if !ok || len(b) > maxGoVersionFile {
			res.Err = "Go VERSION file not understood"
			continue
		}
		src, r1 := cleanText(root)
		res.Items = append(res.Items, markHidden(Item{Kind: KindGoStdlib, Name: "stdlib", Ecosystem: "Go", Version: v,
			Public: true, Source: src, Extra: map[string]string{"where": "installed", "root": src, "reader": "go_install"}}, r1))
	}
	if !found {
		res.Present = false
		return res
	}
	if len(res.Items) == 0 && res.Err == "" { // only a folder on a share: nothing was examined
		res.Err = "the Go folder is on a network share and was not read"
	}
	res.Count = len(res.Items)
	return res
}
