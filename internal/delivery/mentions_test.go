package delivery

import (
	"slices"
	"testing"

	"github.com/patchseer/patchseer/internal/translate"
)

func TestMentions(t *testing.T) {
	const gitKey, edgeKey, cryptoKey = "git|the git development community", "microsoft edge|microsoft", "crypto|x"
	entries := []translate.Entry{
		{Key: gitKey, Keywords: []string{"git"}, Status: "watched"},
		{Key: edgeKey, Keywords: []string{"Microsoft Edge", "edge"}, ExcludeWords: []string{"cutting-edge"}, Status: "watched"},
		{Key: cryptoKey, Keywords: []string{"crypto"}, ExcludeWords: []string{"cryptography"}, Status: "watched"},
		{Key: "python|psf", Keywords: []string{"python"}, Status: "ignored"},
		{Key: "blank|x", Keywords: []string{"", " "}, Status: "watched"},
	}
	cases := []struct {
		text string
		want []string
	}{
		{"GitHub outage hits CI", nil},
		{"GitHub outage; Git 2.55 patched", []string{gitKey}}, // the second occurrence is the word
		{"Git for Windows patches CVE-2026-1", []string{gitKey}},
		{"Cutting-edge research on Edge", nil},
		{"Microsoft Edge 156 fixes a zero-day", []string{edgeKey}},
		{"Cryptography talk", nil},
		{"Crypto wallet drainer", []string{cryptoKey}},
		{"Cryptography and crypto", nil}, // the exclude word wins
		{"Python 3.14 released", nil},    // ignored entries never match
		{"anything", nil},                // an empty keyword never matches
		{"Edge and Git", []string{gitKey, edgeKey}},
	}
	for _, c := range cases {
		if got := Mentions(entries, c.text); !slices.Equal(got, c.want) {
			t.Errorf("Mentions(%q) = %q, want %q", c.text, got, c.want)
		}
	}
}

func TestContainsWord(t *testing.T) {
	cases := []struct {
		text, word string
		want       bool
	}{
		{"git-for-windows 2.55", "git", true},
		{"Notepad++ 8.9 fixes", "notepad++", true},
		{"New Microsoft Edge build", "microsoft edge", true},
		{"GitHub", "git", false},
		{"legit", "git", false},
		{"git2", "git", false},
	}
	for _, c := range cases {
		if got := containsWord(c.text, c.word); got != c.want {
			t.Errorf("containsWord(%q, %q) = %v", c.text, c.word, got)
		}
	}
}
