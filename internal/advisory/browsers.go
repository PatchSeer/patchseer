package advisory

import (
	"encoding/xml"
	"errors"
	"html"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/patchseer/patchseer/internal/version"
)

// MSRC does not cover Chromium CVEs (probe finding 4): Chrome is matched through Chrome Releases,
// Edge through its own security release notes, Brave through its release notes to a Chromium
// version (findings 5, 6). Only versions and CVE IDs are kept, each matched by an ASCII pattern.

var (
	fourPart  = regexp.MustCompile(`\b\d+\.\d+\.\d+\.\d+\b`)
	cveInText = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)
	tag       = regexp.MustCompile(`<[^>]*>`)
)

// htmlText is the visible text of an HTML fragment: tags become spaces, entities are unescaped and
// runs of white space become one space.
func htmlText(s string) string {
	return strings.Join(strings.Fields(html.UnescapeString(tag.ReplaceAllString(s, " "))), " ")
}

// linkedText is htmlText with the CVE IDs a tag holds kept where the tag stood: a release can name
// a CVE only through a link. (The 2026-10-20 Edge sample: release 143.0.3650.80 fixes
// CVE-2025-14174, exploited in the wild, and its visible text names no CVE at all.)
func linkedText(s string) string {
	kept := tag.ReplaceAllStringFunc(html.UnescapeString(s), func(t string) string {
		return " " + strings.Join(cveInText.FindAllString(t, -1), " ") + " "
	})
	return strings.Join(strings.Fields(html.UnescapeString(kept)), " ")
}

// cves returns the distinct CVE IDs in text, sorted.
func cves(text string) []string {
	seen := map[string]bool{}
	var out []string
	for _, id := range cveInText.FindAllString(text, -1) {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// inTheWild returns the CVE IDs of every sentence (the text split after ". ") that says "in the
// wild", distinct and sorted.
func inTheWild(text string) []string {
	var b strings.Builder
	for _, s := range strings.Split(text, ". ") {
		if strings.Contains(strings.ToLower(s), "in the wild") {
			b.WriteString(s)
			b.WriteString(" ")
		}
	}
	return cves(b.String())
}

// ChromeRelease is one "Stable Channel Update for Desktop" post: the build that fixes its CVEs.
type ChromeRelease struct {
	Published       time.Time
	Fixed           string
	CVEs, InTheWild []string
}

// ParseChromeReleases reads the Chrome Releases Atom feed's desktop stable posts (not Extended
// Stable). Fixed is the lowest four-part version of a post when every four-part version in it
// shares its first three parts ("155.0.8059.84/.85": the ".85" is not four-part); a post with none,
// or with two builds, is not guessed at: it is counted in notUnderstood.
func ParseChromeReleases(body []byte) (releases []ChromeRelease, notUnderstood int, err error) {
	var feed struct {
		Entries []struct {
			Title     string `xml:"title"`
			Published string `xml:"published"`
			Content   string `xml:"content"`
		} `xml:"entry"`
	}
	if err := xml.Unmarshal(body, &feed); err != nil {
		return nil, 0, errors.New("chrome releases: not an Atom feed")
	}
	for _, e := range feed.Entries {
		title := strings.ToLower(e.Title)
		if !strings.Contains(title, "stable channel update for desktop") || strings.Contains(title, "extended") {
			continue
		}
		text := htmlText(e.Content)
		fixed, ok := oneBuild(fourPart.FindAllString(text, -1))
		if !ok {
			notUnderstood++
			continue
		}
		published, _ := time.Parse(time.RFC3339, strings.TrimSpace(e.Published))
		linked := linkedText(e.Content)
		releases = append(releases, ChromeRelease{Published: published, Fixed: fixed, CVEs: cves(linked), InTheWild: inTheWild(linked)})
	}
	return releases, notUnderstood, nil
}

// oneBuild is the lowest of versions when all share their first three parts.
func oneBuild(versions []string) (string, bool) {
	if len(versions) == 0 {
		return "", false
	}
	prefix := func(v string) string { return v[:strings.LastIndex(v, ".")] }
	low := versions[0]
	for _, v := range versions[1:] {
		if prefix(v) != prefix(low) {
			return "", false
		}
		if c, ok := version.Dotted(v, low); ok && c < 0 {
			low = v
		}
	}
	return low, true
}

// EdgeRelease is one Microsoft Edge stable desktop release and the Chromium CVEs it fixes.
type EdgeRelease struct {
	Version         string
	CVEs, InTheWild []string
}

var edgeRelease = regexp.MustCompile(`Microsoft released the latest Microsoft Edge([^(]*)\(Version (\d+\.\d+\.\d+\.\d+)\)`)

// ParseEdgeNotes reads the Edge security release notes, one section per <h2>. The words before the
// version's bracket decide: Android or iOS is mobile, Extended is Extended Stable, Stable is a
// release; anything else, or no release sentence, is counted in skipped. Fewer than 10 releases
// means the page changed shape: an error, never a quiet "nothing to match".
func ParseEdgeNotes(body []byte) (releases []EdgeRelease, skipped map[string]int, err error) {
	skipped = map[string]int{}
	for _, section := range strings.Split(string(body), "<h2")[1:] { // the text before the first <h2> is no section
		text := htmlText(section)
		m := edgeRelease.FindStringSubmatch(text)
		switch {
		case m == nil:
			skipped["no release sentence"]++
		case strings.Contains(m[1], "Android") || strings.Contains(m[1], "iOS"):
			skipped["mobile"]++
		case strings.Contains(m[1], "Extended"):
			skipped["extended"]++
		case strings.Contains(m[1], "Stable"):
			linked := linkedText(section) // a CVE a release only links to is still one it fixes
			releases = append(releases, EdgeRelease{Version: m[2], CVEs: cves(linked), InTheWild: inTheWild(linked)})
		default:
			skipped["other"]++
		}
	}
	if len(releases) < 10 {
		return nil, skipped, errors.New("edge notes: fewer than 10 releases (the page changed shape)")
	}
	return releases, skipped, nil
}

// BraveRelease is one Brave desktop release and the Chromium it is built on ("" when its notes do
// not say).
type BraveRelease struct{ Version, Chromium string }

var (
	h2           = regexp.MustCompile(`(?is)<h2[^>]*>(.*?)</h2>`)
	braveRelease = regexp.MustCompile(`Release Notes\s*v(\d+\.\d+\.\d+)`)
	braveChrome  = regexp.MustCompile(`Upgraded Chromium to (\d+\.\d+\.\d+\.\d+)`)
)

// ParseBraveNotes reads the Desktop section of Brave's release notes (from the <h2> whose text is
// "Desktop" to the next <h2>): each <h3> "Release Notes v1.97.57" starts a release, whose Chromium
// is the highest "Upgraded Chromium to ..." in its section. The page shows Android releases with the
// same version numbers, so the region matters.
func ParseBraveNotes(body []byte) ([]BraveRelease, error) {
	page := string(body)
	start := -1
	for _, loc := range h2.FindAllStringSubmatchIndex(page, -1) {
		if strings.EqualFold(htmlText(page[loc[2]:loc[3]]), "Desktop") {
			start = loc[1]
			break
		}
	}
	if start < 0 {
		return nil, errors.New("brave notes: no Desktop section")
	}
	region := page[start:]
	if end := strings.Index(region, "<h2"); end >= 0 {
		region = region[:end]
	}
	var out []BraveRelease
	for _, part := range strings.Split(region, "<h3")[1:] {
		heading, rest, _ := strings.Cut(part, "</h3>")
		if m := braveRelease.FindStringSubmatch(htmlText("<h3" + heading)); m != nil {
			out = append(out, BraveRelease{Version: m[1]})
		} else if len(out) > 0 {
			rest = part // another <h3> inside the current release's notes: still its section
		} else {
			continue
		}
		r := &out[len(out)-1]
		for _, c := range braveChrome.FindAllStringSubmatch(htmlText(rest), -1) {
			if r.Chromium == "" {
				r.Chromium = c[1]
			} else if cmp, ok := version.Dotted(c[1], r.Chromium); ok && cmp > 0 {
				r.Chromium = c[1]
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("brave notes: no desktop release")
	}
	return out, nil
}

var braveDisplay = regexp.MustCompile(`^\d+(\.\d+){2,3}$`)

// BraveVersion turns the version Windows lists for Brave (Chromium major first: "155.1.97.57") into
// Brave's own ("1.97.57"); three parts are kept as they are.
func BraveVersion(display string) (string, bool) {
	if !braveDisplay.MatchString(display) {
		return "", false
	}
	parts := strings.Split(display, ".")
	if len(parts) == 4 {
		parts = parts[1:]
	}
	return strings.Join(parts, "."), true
}

// BraveChromium is the Chromium version of a listed Brave release; one listed without a Chromium
// line inherits the next older listed release's (probe finding 6). Not listed: false.
func BraveChromium(releases []BraveRelease, brave string) (string, bool) {
	for i, r := range releases {
		if r.Version != brave {
			continue
		}
		for _, older := range releases[i:] {
			if older.Chromium != "" {
				return older.Chromium, true
			}
		}
		return "", false
	}
	return "", false
}
