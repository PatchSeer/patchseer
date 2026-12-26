package records

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/fetch"
)

func TestBundleURL(t *testing.T) {
	got, err := BundleURL("2026-10-21")
	if err != nil || got != bundleBase+"cve_2026-10-21_at_end_of_day/2026-10-21_delta_CVEs_at_end_of_day.zip" {
		t.Fatalf("%q %v", got, err)
	}
	for _, bad := range []string{"2026-13-01", "21-10-2026", "2026-10-21/../x", "", "2026-02-30"} {
		if _, err := BundleURL(bad); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}

func TestBundleDays(t *testing.T) {
	now := time.Date(2026, 10, 22, 7, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		last   string
		days   []string
		missed int
	}{
		{"2026-10-18", []string{"2026-10-19", "2026-10-20", "2026-10-21"}, 0},
		{"2026-10-20", []string{"2026-10-21"}, 0},
		{"2026-10-21", nil, 0},
		{"2026-10-25", []string{"2026-10-15", "2026-10-16", "2026-10-17"}, 0}, // a day still to come: the clock was wrong (R6, 2026-12-25)
		{"2026-11-21", []string{"2026-10-15", "2026-10-16", "2026-10-17"}, 0},
		{"2026-10-22", []string{"2026-10-15", "2026-10-16", "2026-10-17"}, 0},
		{"", []string{"2026-10-21"}, 0},
		{"garbage", []string{"2026-10-21"}, 0},
		{"2026-10-12", []string{"2026-10-15", "2026-10-16", "2026-10-17"}, 2},  // 13 and 14 October are beyond 7 days
		{"2026-10-01", []string{"2026-10-15", "2026-10-16", "2026-10-17"}, 13}, // Question 40
	} {
		days, missed := BundleDays(c.last, now, 3, 7)
		if !slices.Equal(days, c.days) || missed != c.missed {
			t.Errorf("BundleDays(%q) = %v, %d; want %v, %d", c.last, days, missed, c.days, c.missed)
		}
	}
}

// writeZip builds a bundle-shaped zip from entries (name -> bytes) in a temp folder.
func writeZip(t *testing.T, entries map[string][]byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cve-bundle.zip")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := zip.NewWriter(f)
	for name, b := range entries {
		e, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		e.Write(b)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	f.Close()
	return path
}

// Milestone 3e, Task 6 (3c minor M8, Review Focus 4): Go's zip reader reads central-directory headers
// until one fails and checks the end record's count only modulo 65,536, so the count is walked from
// the file itself, never trusted, before the zip is opened.
func TestReadBundleCountsTheCentralDirectoryItself(t *testing.T) {
	entries := map[string][]byte{}
	for n := range 11 {
		entries[fmt.Sprintf("deltaCves/CVE-2026-1000%d.json", n)] = nil
	}
	path := writeZip(t, entries)
	if _, _, _, err := readBundle(path, nil, 10); err == nil || err.Error() != "bundle: too many entries" {
		t.Fatalf("11 entries, limit 10: %v", err)
	}
	// The end record claims one entry (bytes 8-11 of the record: this disk's count and the total).
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	end := bytes.LastIndex(b, []byte("PK\x05\x06"))
	if end < 0 {
		t.Fatal("no end record")
	}
	binary.LittleEndian.PutUint16(b[end+8:], 1)
	binary.LittleEndian.PutUint16(b[end+10:], 1)
	patched := filepath.Join(t.TempDir(), "patched.zip")
	if err := os.WriteFile(patched, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := readBundle(patched, nil, 10); err == nil || err.Error() != "bundle: too many entries" {
		t.Fatalf("an end record claiming 1: %v", err)
	}
	// At the limit the count passes; these empty entries then parse as no record.
	if _, _, _, err := readBundle(path, nil, 11); err == nil || err.Error() != "bundle: no records" {
		t.Fatalf("11 entries, limit 11: %v", err)
	}
}

// Final review I1 (milestone 3e): with data before the archive, archive/zip shifts the directory
// unless a whole header parses at the stated offset, a test the walk cannot repeat cheaply (a decoy
// header with only its signature right sent the walk to one directory and Go to another). A real
// bundle has nothing before its first entry, so such a zip is refused before it is opened.
func TestReadBundleRefusesDataBeforeTheArchive(t *testing.T) {
	entries := map[string][]byte{}
	for n := range 11 {
		entries[fmt.Sprintf("deltaCves/CVE-2026-1000%d.json", n)] = nil
	}
	b, err := os.ReadFile(writeZip(t, entries))
	if err != nil {
		t.Fatal(err)
	}
	shifted := filepath.Join(t.TempDir(), "shifted.zip")
	if err := os.WriteFile(shifted, append(bytes.Repeat([]byte{'x'}, 4096), b...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := readBundle(shifted, nil, 11); err == nil || err.Error() != "bundle: not a readable zip" {
		t.Fatalf("data before the archive: %v", err)
	}
}

func TestReadBundleEmptyIsAnError(t *testing.T) { // Review Focus 1
	if _, _, _, err := ReadBundle(writeZip(t, nil), nil); err == nil {
		t.Fatal("zero entries must be an error")
	}
	if _, _, _, err := ReadBundle(writeZip(t, map[string][]byte{"deltaCves/x.txt": []byte("x")}), nil); err == nil {
		t.Fatal("zero parsed records must be an error")
	}
	if _, _, _, err := ReadBundle(filepath.Join(t.TempDir(), "missing.zip"), nil); err == nil {
		t.Fatal("a missing file must be an error")
	}
}

func TestFetchBundleNotYetAndRedirectHost(t *testing.T) { // Review Focus 5
	var asked fetch.Request
	status, body := 404, []byte(nil)
	get := func(_ context.Context, r fetch.Request) (*fetch.Response, error) {
		asked = r
		return &fetch.Response{Status: status, Body: body}, nil
	}
	path := filepath.Join(t.TempDir(), "cve-bundle.zip")
	notYet, err := FetchBundle(context.Background(), get, "2026-10-21", path, true)
	if err != nil || !notYet {
		t.Fatalf("404 for yesterday before publication: not yet; got %v %v", notYet, err)
	}
	if want, _ := BundleURL("2026-10-21"); asked.URL != want || !slices.Equal(asked.RedirectHosts, BundleRedirectHosts) {
		t.Fatalf("asked %+v", asked)
	}
	if _, err := FetchBundle(context.Background(), get, "2026-10-20", path, false); err == nil {
		t.Fatal("404 for an older day is a failure")
	}
	status, body = 200, []byte("<html>not a zip")
	if _, err := FetchBundle(context.Background(), get, "2026-10-21", path, true); err == nil || !strings.Contains(err.Error(), "not a zip") {
		t.Fatalf("%v", err)
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("a body that is not a zip must not be written")
	}
	body = []byte("PK\x03\x04rest")
	if notYet, err := FetchBundle(context.Background(), get, "2026-10-21", path, true); err != nil || notYet {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); !bytes.Equal(b, body) {
		t.Fatal("the zip was not written as received")
	}
	failing := func(context.Context, fetch.Request) (*fetch.Response, error) {
		return nil, errors.New("dial github.com: refused")
	}
	if _, err := FetchBundle(context.Background(), failing, "2026-10-21", path, true); err == nil || strings.Contains(err.Error(), "github") {
		t.Fatalf("a request error is fixed text: %v", err)
	}
}
