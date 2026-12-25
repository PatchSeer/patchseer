package inventory

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"
)

// utf16File is text as Windows PowerShell 5.1 writes it with "pip freeze > requirements.txt":
// a byte-order mark, then UTF-16 code units.
func utf16File(s string, order binary.AppendByteOrder) []byte {
	b := order.AppendUint16(nil, 0xFEFF)
	for _, u := range utf16.Encode([]rune(s)) {
		b = order.AppendUint16(b, u)
	}
	return b
}

// pip strips a UTF-8 byte-order mark and decodes a UTF-16 file, so an index option on the first
// line of such a file counts, and so does a pin there (plan re-review). A UTF-32 file is not read:
// it counts as unparseable and private, never guessed public.
func TestRequirementsReadAsPipReadsThem(t *testing.T) {
	cases := []struct {
		name       string
		body       []byte
		n          int
		private    bool
		unreadable bool
	}{
		{"UTF-8 BOM before an index option", []byte("\xEF\xBB\xBF--index-url https://pkgs.corp.example/simple\nrequests==2.32.3\n"), 1, true, false},
		{"UTF-8 BOM before a pin", []byte("\xEF\xBB\xBFrequests==2.32.3\nflask==3.0.0\n"), 2, false, false},
		{"UTF-16LE with an index option", utf16File("--extra-index-url https://pkgs.corp.example/simple\r\nrequests==2.32.3\r\n", binary.LittleEndian), 1, true, false},
		{"UTF-16LE pins", utf16File("requests==2.32.3\r\nflask==3.0.0\r\n", binary.LittleEndian), 2, false, false},
		{"UTF-16BE pins", utf16File("requests==2.32.3\n", binary.BigEndian), 1, false, false},
		{"UTF-32LE", []byte{0xFF, 0xFE, 0, 0, 'r', 0, 0, 0}, 0, true, true},
		{"UTF-32BE", []byte{0, 0, 0xFE, 0xFF, 0, 0, 0, 'r'}, 0, true, true},
	}
	for _, c := range cases {
		items, n, _, err := parseRequirements(c.body)
		if c.unreadable {
			if err == nil || !requirementsPrivate(c.body) {
				t.Errorf("%s: err = %v, private %v; want an error and private", c.name, err, requirementsPrivate(c.body))
			}
			continue
		}
		if err != nil || n != c.n || len(items) != c.n {
			t.Errorf("%s: n=%d items=%d err=%v, want %d pins", c.name, n, len(items), err, c.n)
			continue
		}
		for _, it := range items {
			if it.Public == c.private {
				t.Errorf("%s: %s Public = %v, want %v", c.name, it.Name, it.Public, !c.private)
			}
		}
	}
}

// pip reads requirements-file options with optparse, which accepts any unambiguous prefix of a
// long option: an abbreviated index option counts as the option (plan re-review). A short option
// is never expanded: "-e ./pkg" (an editable install) stays public.
func TestAbbreviatedPipOptionsCount(t *testing.T) {
	cases := []struct {
		option  string
		private bool
	}{
		{"--extra-index https://x.example/simple", true},
		{"--extra=https://x.example/simple", true},
		{"--extra-index", true}, // no value: pip refuses the file; never guess public
		{"--Extra-Index https://x.example/simple", true},
		{"--find ./wheels", true},
		{"--trusted nexus.corp.example", true},
		{"--index https://nexus.corp.example/simple", true},
		{"--index https://pypi.org/simple", false},
		{"--index-url https://pypi.org/simple", false},
		{"--no-index", true}, // pip installs only from --find-links: never pypi.org (final review, Important 2)
		{"--no-i", true},
		{"--no-binary :all:", false},
		{"-e ./local-pkg", false},
	}
	for _, c := range cases {
		items, n, _, err := parseRequirements([]byte(c.option + "\nrequests==2.32.3\n"))
		if err != nil || n != 1 || len(items) != 1 {
			t.Fatalf("%q: n=%d err=%v", c.option, n, err)
		}
		if items[0].Public == c.private {
			t.Errorf("%q: Public = %v, want %v", c.option, items[0].Public, !c.private)
		}
	}
}

// The folder rule (Question 14) sees an index option behind a byte-order mark too.
func TestBOMIndexOptionMakesItsFolderPrivate(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "app")
	os.MkdirAll(dir, 0o700)
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("\xEF\xBB\xBF--extra-index-url https://pkgs.corp.example/simple\n-r requirements-base.txt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "requirements-base.txt"), []byte("idna==3.7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := Lockfiles{Roots: []string{root}}.Read(context.Background())
	m := byName(r.Items)
	if r.Err != "" || len(m) != 1 { // precondition: the pin was read
		t.Fatalf("Err=%q items=%d, want idna", r.Err, len(m))
	}
	if m["idna"].Public {
		t.Fatal("idna is public: the BOM hid its folder's private index")
	}
}
