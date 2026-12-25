package delivery

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/patchseer/patchseer/internal/translate"
)

// Mentions is the Key of every watched entry that a news, blog or talk text names (spec §6.3):
// any keyword as a whole word or phrase, case-insensitively, and none of its exclude words (the
// "crypto matched encryption talks" trap). Sorted, each once. An empty keyword never matches.
func Mentions(entries []translate.Entry, text string) []string {
	var keys []string
	for _, e := range entries {
		if e.Status != "watched" || !anyWord(text, e.Keywords) || anyWord(text, e.ExcludeWords) {
			continue
		}
		keys = append(keys, e.Key)
	}
	slices.Sort(keys)
	return slices.Compact(keys)
}

func anyWord(text string, words []string) bool {
	for _, w := range words {
		if containsWord(text, w) {
			return true
		}
	}
	return false
}

// containsWord reports whether word occurs in text, case-insensitively, where the rune before it and
// the rune after it (when there are any) are neither letters nor digits: "git" is in "git-for-windows"
// and "Git 2.55" but not in "GitHub". Every occurrence is tried, not only the first.
func containsWord(text, word string) bool {
	word = strings.ToLower(strings.TrimSpace(word))
	if word == "" {
		return false
	}
	text = strings.ToLower(text)
	for from := 0; from <= len(text)-len(word); {
		i := strings.Index(text[from:], word)
		if i < 0 {
			return false
		}
		i += from
		end := i + len(word)
		before, _ := utf8.DecodeLastRuneInString(text[:i])
		after, _ := utf8.DecodeRuneInString(text[end:])
		if (i == 0 || !wordRune(before)) && (end == len(text) || !wordRune(after)) {
			return true
		}
		_, size := utf8.DecodeRuneInString(text[i:])
		from = i + size
	}
	return false
}

func wordRune(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }
