package state

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type sample struct {
	A string `json:"a"`
	B int    `json:"b"`
}

func TestRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "x.json")
	if err := WriteJSON(p, sample{A: "hi", B: 2}); err != nil {
		t.Fatal(err)
	}
	var got sample
	found, err := ReadJSON(p, &got)
	if err != nil || !found || got != (sample{A: "hi", B: 2}) {
		t.Fatalf("found=%v err=%v got=%+v", found, err, got)
	}
}

func TestMissingFileIsNotAnError(t *testing.T) {
	var got sample
	found, err := ReadJSON(filepath.Join(t.TempDir(), "nope.json"), &got)
	if found || err != nil {
		t.Fatalf("found=%v err=%v, want false, nil", found, err)
	}
}

func TestCorruptFileIsANamedError(t *testing.T) {
	p := filepath.Join(t.TempDir(), "status.json")
	os.WriteFile(p, []byte(`{"a": "trunc`), 0o600)
	var got sample
	found, err := ReadJSON(p, &got)
	if !found || err == nil || !strings.Contains(err.Error(), "status.json") {
		t.Fatalf("found=%v err=%v, want found and an error naming the file", found, err)
	}
}

func TestNoTempFileLeftBehind(t *testing.T) {
	dir := t.TempDir()
	if err := WriteJSON(filepath.Join(dir, "x.json"), sample{}); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("folder holds %d entries, want only x.json", len(entries))
	}
}

func TestWriteFileRoundTripAndNoTemp(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "cache", "kev.body")
	if err := WriteFile(p, []byte("raw bytes")); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil || string(b) != "raw bytes" {
		t.Fatalf("got %q, %v", b, err)
	}
	entries, _ := os.ReadDir(filepath.Dir(p))
	if len(entries) != 1 {
		t.Fatalf("folder holds %d entries, want only kev.body", len(entries))
	}
}

func TestWriteFileFailedRenameLeavesNoTemp(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "x.body")
	if err := os.Mkdir(target, 0o700); err != nil { // a folder where the file should go: rename fails
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(target, "keep"), []byte("x"), 0o600)
	if err := WriteFile(target, []byte("data")); err == nil {
		t.Fatal("rename over a non-empty folder must fail")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("a temp file was left behind: %d entries", len(entries))
	}
}
