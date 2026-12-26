package delivery

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// The digest folder may be one the user already keeps notes in, and dated notes are named like digests
// (R10, 2026-12-25). So a file is deleted, or written over, only when its first lines are PatchSeer's.

const (
	digestTitle = "# Security digest "
	// pageMark is how the policy line of every version's page begins, the ones from before the rename included.
	pageMark = `http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src 'none'`
	oursHead = 4096
)

// ErrNotOurs: a file of that name is there, and PatchSeer did not write it.
var ErrNotOurs = errors.New("the file there is not PatchSeer's")

// Ours says whether a file of this name that begins with head is one PatchSeer wrote.
func Ours(name string, head []byte) bool {
	text := string(head[:min(len(head), oursHead)])
	switch {
	case name == "URGENT.md":
		return strings.HasPrefix(text, strings.TrimSpace(urgentHeader))
	case name == "report.html":
		return strings.Contains(text, pageMark)
	case digestFileName.MatchString(name):
		first, _, _ := strings.Cut(text, "\n")
		return strings.TrimSuffix(first, "\r") == digestTitle+strings.TrimSuffix(name, ".md")
	}
	return false
}

// OursAt is Ours for a file on the disk; false for one that cannot be read. The caller has made sure that
// it is a plain file.
func OursAt(path string) bool {
	head, err := readHead(path)
	return err == nil && Ours(filepath.Base(path), head)
}

// MayReplace is nil when a file can be written at path: nothing is there, or PatchSeer's own, or a file that
// holds nothing (what a power cut can leave). A link is replaced, never followed, so what it points at stays.
func MayReplace(path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) || (err == nil && fi.Mode()&fs.ModeSymlink != 0) {
		return nil
	}
	if err != nil {
		return err
	}
	head, err := readHead(path)
	if err != nil {
		return err
	}
	if len(bytes.Trim(head, "\x00")) == 0 || Ours(filepath.Base(path), head) {
		return nil
	}
	return ErrNotOurs
}

func readHead(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, oursHead))
}
