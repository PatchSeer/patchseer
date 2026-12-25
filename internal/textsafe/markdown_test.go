package textsafe

import "testing"

func TestMarkdown(t *testing.T) {
	esc := string(rune(0x1B))
	cases := map[string]string{
		"a|b":                       `a\|b`,
		"<script>alert(1)</script>": `&lt;script&gt;alert\(1\)&lt;/script&gt;`,
		"O'Brien \"x\" & y":         "O&apos;Brien &quot;x&quot; &amp; y",
		"![img](http://x)":          `\!\[img\]\(http://x\)`,
		`back\slash`:                `back\\slash`,
		"50% ~ $5 = *b* _i_ #h `c`": `50\% \~ \$5 \= \*b\* \_i\_ \#h ` + "\\`c\\`",
		"line1\nline2\tend":         "line1 line2 end",
		"x" + esc + "[31mred":       `x\[31mred`,
	}
	for in, want := range cases {
		if got, _ := Markdown(in); got != want {
			t.Errorf("Markdown(%q) = %q, want %q", in, got, want)
		}
	}
	if _, hidden := Markdown("a" + string(rune(0x202E)) + "b"); !hidden {
		t.Fatal("the hidden-text flag must come through")
	}
}

func TestLink(t *testing.T) {
	ok := map[string]string{
		"https://support.microsoft.com/help/5000000": "<https://support.microsoft.com/help/5000000>",
		"http://example.com/a?b=1":                   "<http://example.com/a?b=1>",
	}
	for in, want := range ok {
		if got, good := Link(in); !good || got != want {
			t.Errorf("Link(%q) = %q %v", in, got, good)
		}
	}
	for _, bad := range []string{"javascript:alert(1)", "data:text/html,x", "file:///C:/x", "https://user:pw@example.com/",
		"https://exa mple.com/", "https://example.com/<x>", "https:///nohost", "ftp://example.com/", ""} {
		if _, good := Link(bad); good {
			t.Errorf("Link(%q) accepted", bad)
		}
	}
}
