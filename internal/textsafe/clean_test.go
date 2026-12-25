package textsafe

import "testing"

// r builds a one-character string from a code point. Invisible and bidi characters are written
// this way, never as literal characters or escapes, so the test source itself stays plain ASCII.
func r(cp rune) string { return string(cp) }

func TestClean(t *testing.T) {
	cases := []struct {
		name, in, want string
		removed        bool
	}{
		{"plain name untouched", "Notepad++ (64-bit x64)", "Notepad++ (64-bit x64)", false},
		{"accents untouched", "Caf" + r(0xE9) + " Pr" + r(0xEA) + "t", "Caf" + r(0xE9) + " Pr" + r(0xEA) + "t", false},
		{"newline and tab kept", "a" + r(0x09) + "b" + r(0x0A) + "c", "a" + r(0x09) + "b" + r(0x0A) + "c", false},
		{"ESC sequence stripped (OSC 52 clipboard write)", "x" + r(0x1B) + "]52;c;ZXZpbA==" + r(0x07) + "y", "x]52;c;ZXZpbA==y", true},
		{"C1 CSI stripped", "a" + r(0x9B) + "31mb", "a31mb", true},
		{"unicode tag characters stripped", "hi" + r(0xE0049) + r(0xE0067), "hi", true},
		{"zero-width stripped", "pay" + r(0x200B) + "pal", "paypal", true},
		{"bidi override stripped", "abc" + r(0x202E) + "exe.txt", "abcexe.txt", true},
		{"BOM stripped", r(0xFEFF) + "name", "name", true},
		{"DEL stripped", "a" + r(0x7F) + "b", "ab", true},
	}
	for _, c := range cases {
		got, removed := Clean(c.in)
		if got != c.want || removed != c.removed {
			t.Errorf("%s: Clean(%q) = %q,%v want %q,%v", c.name, c.in, got, removed, c.want, c.removed)
		}
	}
}
