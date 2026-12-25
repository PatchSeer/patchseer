package textsafe

import (
	"net/url"
	"strings"
)

// htmlEscape runs before the Markdown escapes: "&apos;" rather than "&#39;", whose "#" the Markdown
// pass would escape and so break the entity.
var htmlEscape = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")

// markdownSpecial are the characters a backslash escapes, so fetched or local text can never make
// a link, an image, a table cell, emphasis or a heading in URGENT.md or the digest (spec §7.2).
const markdownSpecial = "\\`*_[]()#!|~=$%"

// Markdown makes untrusted text safe as one line of Markdown: Clean, then HTML escapes, then a
// backslash before every Markdown special character; line breaks and tabs become spaces. The bool
// is Clean's "hidden text removed".
func Markdown(s string) (string, bool) {
	c, hidden := Clean(strings.ReplaceAll(s, "\r", " "))
	c = htmlEscape.Replace(c)
	var b strings.Builder
	for _, r := range c {
		switch {
		case r == '\n' || r == '\t':
			b.WriteByte(' ')
		case strings.ContainsRune(markdownSpecial, r):
			b.WriteByte('\\')
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String(), hidden
}

// Link writes a link as a Markdown autolink "<URL>" only when it is http:// or https:// with a host,
// no user part, and nothing but printable ASCII other than <, >, quotes, a backslash or a backtick.
func Link(raw string) (string, bool) {
	if raw == "" {
		return "", false
	}
	for _, r := range raw {
		if r < 0x21 || r > 0x7E || strings.ContainsRune("<>\"\\`", r) {
			return "", false
		}
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Hostname() == "" || u.User != nil {
		return "", false
	}
	return "<" + raw + ">", true
}
