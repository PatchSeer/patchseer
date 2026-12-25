// Package textsafe makes untrusted text safe to store and display (spec §7.2). Every string
// read from outside the program, fetched or local, passes through Clean.
package textsafe

import (
	"strings"
	"unicode/utf8"
)

// Clean removes control characters (except newline and tab), Unicode tag characters, zero-width
// and bidi controls, the BOM, and invalid UTF-8. removed reports whether anything was taken out.
func Clean(s string) (string, bool) {
	var b strings.Builder
	removed := false
	for _, r := range s {
		if drop(r) {
			removed = true
			continue
		}
		b.WriteRune(r)
	}
	return b.String(), removed
}

func drop(r rune) bool {
	switch {
	case r == 0x0A || r == 0x09: // newline and tab are kept
		return false
	case r < 0x20, r == 0x7f, r >= 0x80 && r <= 0x9f: // C0, DEL, C1 (ESC and CSI live here)
		return true
	case r >= 0xE0000 && r <= 0xE007F: // Unicode tag characters ("ASCII smuggling")
		return true
	case r >= 0x200B && r <= 0x200F, r >= 0x2060 && r <= 0x2064, r == 0xFEFF: // zero-width, BOM
		return true
	case r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069, r == 0x061C: // bidi controls
		return true
	case r == utf8.RuneError: // invalid UTF-8
		return true
	}
	return false
}
