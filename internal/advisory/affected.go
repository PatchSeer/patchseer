package advisory

import (
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/patchseer/patchseer/internal/version"
)

// Verdict is whether an installed version is affected by a CVE record's product. Unknown means
// "could not be compared": a caller makes it "possibly affected" (or, when exploited, "check your
// version"), never "not affected".
type Verdict string

const (
	NotAffected Verdict = "not_affected"
	Affected    Verdict = "affected"
	Unknown     Verdict = "unknown"
)

// Evaluate reads the product's ranges in order (CVE JSON 5), pinned on the probe's real traps.
// It returns Affected with the smallest fixed version it knows, NotAffected, or Unknown.
func (p Product) Evaluate(installed string) (v Verdict, fixed string) {
	v, fixed, _ = p.evaluate(installed)
	return v, fixed
}

// NewerThanListed reports why Evaluate says Unknown when it does: true only when the product's
// default of affected met a version above every range it lists, all of them marked affected;
// false when a comparison failed or the default is "unknown". It reads the same pass as Evaluate.
func (p Product) NewerThanListed(installed string) bool {
	_, _, newer := p.evaluate(installed)
	return newer
}

func (p Product) evaluate(installed string) (v Verdict, fixed string, newer bool) {
	p.Versions = plainRanges(p.Versions)
	tracks, ambiguous, lowest := p.openTracks(installed)
	unknown, fixedOn := false, false // fixedOn: inside "fixed from here on", unless a later line is affected again
	for i, r := range p.Versions {
		if tracks[i] { // the open-start ranges holding installed decide together, at the first one's turn
			if ambiguous {
				unknown = true
				continue
			}
			return Affected, lowest, false
		}
		limit, orEqual := r.LessThan, false
		if limit == "" && r.LessThanOrEqual != "" {
			limit, orEqual = r.LessThanOrEqual, true
		}
		var inside, ok bool
		if m := series.FindStringSubmatch(r.Version); m != nil && r.Status == "affected" {
			// "8.3.*" below 8.3.36 (PHP's CNA, probe finding 4): the series from 8.3.0 up to the fix.
			inside, ok = inSeries(installed, m[1], limit, orEqual)
		} else if limit == "" {
			// No limit (rules 1 and 3).
			if unspecified(r.Version) { // "n/a" and friends (probe finding 8): nothing to compare
				if r.Status == "affected" {
					unknown = true
				}
				continue
			}
			if strings.EqualFold(r.Version, "all") {
				if res, ok := status(r.Status); ok {
					return res, "", false
				}
				unknown = true
				continue
			}
			c, ok := compare(installed, r.Version)
			if !ok {
				unknown = true
				continue
			}
			if c == 0 {
				if res, ok := status(r.Status); ok {
					return res, "", false
				}
				unknown = true
			}
			continue
		} else {
			// With a limit (rule 2).
			switch {
			case r.VersionType == "git":
				unknown = true
				continue
			case strings.Contains(limit, "*") && r.Status == "unaffected":
				inside, ok = fromFix(installed, r.Version, limit)
			case strings.Contains(limit, "*"):
				unknown = true
				continue
			default:
				inside, ok = within(installed, r, limit, orEqual)
			}
		}
		if !ok {
			unknown = true
			continue
		}
		if !inside {
			continue
		}
		st, ok := applyChanges(installed, r)
		if !ok {
			unknown = true
			continue
		}
		switch st {
		case "affected":
			return Affected, fixedFor(installed, r, orEqual), false
		case "unaffected":
			if limit != "*" {
				return NotAffected, "", false
			}
			fixedOn = true
		default:
			unknown = true
		}
	}
	if unknown {
		return Unknown, "", false
	}
	if fixedOn {
		return NotAffected, "", false
	}
	// Question 24: outside every listed range, an absent or "unaffected" defaultStatus is not
	// affected, "unknown" is possibly affected, "affected" is affected. (The strict schema reading,
	// absent = unknown, would make almost every KEV match "check your version".) Amended
	// 2026-10-22: "affected" is Unknown above every listed range when all are marked affected.
	switch p.DefaultStatus {
	case "", "unaffected":
		if p.onlyFixes() {
			if p.DefaultStatus != "" { // it names fixes and calls the rest unaffected: which is meant?
				return Unknown, "", false
			}
			return Affected, p.nextFix(installed), false
		}
		return NotAffected, "", false
	case "affected":
		if p.newer(installed) {
			return Unknown, "", true
		}
		return Affected, "", false
	}
	return Unknown, "", false // "unknown" (the ADP's default, probe finding 9) or anything else
}

// plainRanges turns a range written as text in the version field ("< 8.9.8", ">= 2.3.0, < 2.8.0",
// "<= 2.3", "= 1.4": GitHub's CNA) into its bounds. Any other text stays as it is, and does not compare.
func plainRanges(in []Range) []Range {
	out := make([]Range, len(in))
	for i, r := range in {
		out[i] = r
		if r.LessThan != "" || r.LessThanOrEqual != "" || r.VersionType == "git" || !strings.ContainsAny(r.Version, "<>=") {
			continue
		}
		plain, lower, ok := r, "", true
		plain.Version = ""
		for _, part := range strings.Split(r.Version, ",") {
			m := textBound.FindStringSubmatch(strings.TrimSpace(part))
			switch {
			case m == nil:
				ok = false
			case m[1] == ">=" && lower == "":
				lower, _, _ = strings.Cut(m[2], "-rc") // from its release candidates on (Git): the line starts there
			case m[1] == "<" && plain.LessThan == "" && plain.LessThanOrEqual == "":
				plain.LessThan = m[2]
			case m[1] == "<=" && plain.LessThan == "" && plain.LessThanOrEqual == "":
				plain.LessThanOrEqual = m[2]
			case m[1] == "=" && !strings.Contains(r.Version, ","):
				plain.Version = m[2]
			default:
				ok = false
			}
		}
		if limited := plain.LessThan != "" || plain.LessThanOrEqual != ""; limited {
			plain.Version = lower
			if lower == "" {
				plain.Version = "0"
			}
		} else if plain.Version == "" {
			ok = false
		}
		if end := plain.LessThan + plain.LessThanOrEqual; end != "" && ok { // "< 1.2, >= 2.0" holds nothing
			c, comparable := compare(plain.Version, end)
			ok = comparable && (c < 0 || c == 0 && plain.LessThanOrEqual != "")
		}
		if ok {
			out[i] = plain
		}
	}
	return out
}

// textBound is one bound of a range written as text.
var textBound = regexp.MustCompile(`^(>=|<=|<|=)[ ]*v?([0-9][0-9A-Za-z.+-]*)$`)

// fromFix reports whether installed is at or past fix and inside a limit with a star: "*" is every later
// version, "153.*" the rest of that line.
func fromFix(installed, fix, limit string) (inside, ok bool) {
	c, ok := compare(installed, fix)
	if !ok {
		return false, false
	}
	if limit == "*" {
		return c >= 0, true
	}
	m := series.FindStringSubmatch(limit)
	if m == nil {
		return false, false
	}
	in, ok := inSeries(installed, m[1], "", false)
	return in && c >= 0, ok
}

// onlyFixes: the product lists nothing but unaffected ranges, one of them every version from there on
// ("*"). That is how Mozilla writes "fixed in": what is outside is what the record is about.
func (p Product) onlyFixes() bool {
	open := false
	for _, r := range p.Versions {
		if r.Status != "unaffected" {
			return false
		}
		open = open || r.LessThan == "*" || r.LessThanOrEqual == "*"
	}
	return open
}

// nextFix is the lowest fixed version above installed: the end of its own line, or of the next.
func (p Product) nextFix(installed string) (fix string) {
	for _, r := range p.Versions {
		if c, ok := compare(installed, r.Version); !ok || c >= 0 {
			continue
		}
		if c, ok := compare(r.Version, fix); fix == "" || ok && c < 0 {
			fix = r.Version
		}
	}
	return fix
}

// OnlyOlderSingles: the product lists single affected versions and nothing else (no limit, no series,
// no status change, no unaffected version), and one of them is older than installed on its major line.
// Grafana's CVE-2026-142621 names 13.0.0 that way and means "since 13.0.0": 13.4.0 was affected, while
// Evaluate reads the record as written, not affected (found 2026-12-23). It says only "could not tell".
func (p Product) OnlyOlderSingles(installed string) bool {
	older := false
	for _, r := range p.Versions {
		if r.Status != "affected" || r.LessThan != "" || r.LessThanOrEqual != "" || len(r.Changes) > 0 || r.VersionType == "git" {
			return false
		}
		c, ok := compare(installed, r.Version) // "13.3.*", "all" and "n/a" do not compare
		if !ok {
			return false
		}
		older = older || c > 0 && leadingNumber(installed) == leadingNumber(r.Version)
	}
	return older
}

// newer: installed compares above every range the product lists, and each is marked affected. A
// record cannot speak for releases newer than any it names: Adobe's CVE-2023-26369 lists only
// Acrobat 2020's track with a default of affected, which read Acrobat 26 as affected for ever. A
// range marked unaffected places the boundary itself ("introduced in 5.0", a list of fixed
// versions), so the default above it stands, and a product with no ranges has nothing to be above.
func (p Product) newer(installed string) bool {
	if len(p.Versions) == 0 {
		return false
	}
	for _, r := range p.Versions {
		if r.Status != "affected" || !above(installed, r) {
			return false
		}
	}
	return true
}

// above: installed is past an affected range that evaluate has already compared it with and found
// it outside of (newer runs only then, so a form that cannot be compared never reaches here):
// at or past its limit, past its series' base ("8.3.*"), or past its exact version.
func above(installed string, r Range) bool {
	limit := r.LessThan
	if limit == "" {
		limit = r.LessThanOrEqual
	}
	if m := series.FindStringSubmatch(r.Version); limit == "" && m != nil {
		limit = m[1]
	}
	if limit != "" {
		c, ok := version.Loose(installed, limit)
		return ok && c >= 0
	}
	c, ok := version.Loose(installed, r.Version)
	return ok && c > 0
}

// openTracks gathers the affected ranges that start from the beginning (openStart), carry no
// changes and hold installed, so that they decide together (found 2026-10-27: a record listing
// "unspecified < 102.15" and "unspecified < 115.2" read a patched 102.20 as affected with fix
// 115.2). Each such range alone is honest; side by side they are tracks, and a version past
// another affected range's limit but below this one's cannot be placed, so the group is ambiguous
// ("could not be compared"). The exception keeps a version on its own track: when it shares its
// leading number with the containing range's limit (PostgreSQL 16.4 against "0 < 15.9" and
// "0 < 16.5"), that range decides as before. Minor-version tracks ("1.2.x" beside "1.3.x") share
// a leading number and are not told apart: a documented limit. Otherwise the fix is the lowest
// limit among the group, "" when that limit is a lessThanOrEqual one (it names the last affected
// version). Another range whose limit cannot be compared is no evidence here.
func (p Product) openTracks(installed string) (in []bool, ambiguous bool, lowest string) {
	in = make([]bool, len(p.Versions))
	lowestAt := -1
	for i, r := range p.Versions {
		limit, orEqual, ok := rangeLimit(r)
		if !ok || r.Status != "affected" || len(r.Changes) > 0 || !openStart(r) || series.MatchString(r.Version) {
			continue
		}
		if inside, ok := within(installed, r, limit, orEqual); !ok || !inside {
			continue
		}
		in[i] = true
		if p.pastAnotherTrack(installed, i, limit) {
			ambiguous = true
		}
		if lowestAt < 0 {
			lowestAt = i
			continue
		}
		l, _, _ := rangeLimit(p.Versions[lowestAt])
		if c, ok := compare(limit, l); ok && c < 0 {
			lowestAt = i
		}
	}
	if lowestAt >= 0 {
		r := p.Versions[lowestAt]
		_, orEqual, _ := rangeLimit(r)
		lowest = fixedFor(installed, r, orEqual)
	}
	return in, ambiguous, lowest
}

// pastAnotherTrack: installed is at or past the limit of another affected range (past it, for a
// lessThanOrEqual limit) that compares below limit, and installed does not share its leading
// number with limit.
func (p Product) pastAnotherTrack(installed string, self int, limit string) bool {
	if leadingNumber(installed) == leadingNumber(limit) {
		return false
	}
	for j, o := range p.Versions {
		other, orEqual, ok := rangeLimit(o)
		if j == self || !ok || o.Status != "affected" {
			continue
		}
		c, ok := compare(installed, other)
		if !ok || c < 0 || (orEqual && c == 0) {
			continue
		}
		if c, ok := compare(other, limit); ok && c < 0 {
			return true
		}
	}
	return false
}

// rangeLimit is a range's upper limit when it has one that can be compared as a version (not a
// wildcard, not a git commit).
func rangeLimit(r Range) (limit string, orEqual, ok bool) {
	limit = r.LessThan
	if limit == "" && r.LessThanOrEqual != "" {
		limit, orEqual = r.LessThanOrEqual, true
	}
	if limit == "" || strings.Contains(limit, "*") || r.VersionType == "git" {
		return "", false, false
	}
	return limit, orEqual, true
}

// openStart: the range's lower bound reads "from the start": zero ("0", "0.0.0"), any unspecified
// spelling, or a Version equal to LessThan (Chrome's empty [fix, fix), probe finding 7).
func openStart(r Range) bool {
	return zero.MatchString(r.Version) || unspecified(r.Version) || r.Version == r.LessThan
}

func unspecified(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "n/a", "*", "", "unknown", "unspecified":
		return true
	}
	return false
}

func status(s string) (Verdict, bool) {
	switch s {
	case "affected":
		return Affected, true
	case "unaffected":
		return NotAffected, true
	}
	return Unknown, false
}

// within reports whether installed is inside [lower, limit) (or [lower, limit] with orEqual). The
// lower bound zero ("0", "0.0.0"), any unspecified spelling ("unspecified", "n/a", "*", "unknown",
// empty), or a Version equal to LessThan means "from the start": Chrome's CNA writes a fixed version
// as the empty range [fix, fix) (probe finding 7), and reading it literally would call every unfixed
// Chrome "not affected"; its older records write "unspecified" below the fix (CVE-2018-17463), and
// reading that as a version made every one "could not be compared". A zero never meets compare's
// year rule, since no version is below it. ok is false when a comparison cannot be made.
func within(installed string, r Range, limit string, orEqual bool) (inside, ok bool) {
	lower := r.Version
	if openStart(r) {
		lower = ""
	}
	if lower != "" {
		c, ok := compare(installed, lower)
		if !ok {
			return false, false
		}
		if c < 0 {
			return false, true
		}
	}
	c, ok := compare(installed, limit)
	if !ok {
		return false, false
	}
	return c < 0 || (orEqual && c == 0), true
}

// compare is version.Loose for an installed version against a record's version, except that a
// version led by a four-digit year (1990-2099) is never compared with one led by a number below
// 100. Adobe's older records write Acrobat 21.001.20150 as 2021.001.20150, so Acrobat 26.002.21931
// read as below it (2026-10-27); a vendor may also really move from 15.x to 2023.x. Which one a
// record means cannot be told, so such a range "could not be compared".
func compare(installed, v string) (int, bool) {
	a, b := leadingNumber(installed), leadingNumber(v)
	if year(a) && b < 100 || a < 100 && year(b) {
		return 0, false
	}
	return version.Loose(installed, v)
}

// leadingNumber is the number a version starts with, after a v as version.Loose allows. A version
// starting with no digit reads as 0 here, and version.Loose cannot compare it either; one too long
// to parse reads as the largest int, neither a year nor short.
func leadingNumber(v string) int {
	v = strings.TrimPrefix(strings.TrimPrefix(v, "v"), "V")
	i := 0
	for i < len(v) && v[i] >= '0' && v[i] <= '9' {
		i++
	}
	n, _ := strconv.Atoi(v[:i])
	return n
}

func year(n int) bool { return n >= 1990 && n <= 2099 }

// series is a range version naming a whole series with a trailing wildcard ("8.3.*").
var series = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+)*)\.\*$`)

// zero is a version that is all zeros ("0", "0.0.0"): the start of every version line.
var zero = regexp.MustCompile(`^0+(?:\.0+)*$`)

// inSeries reports whether installed is in the series base (from base.0 below the next base) and,
// when a limit is given, below it (or at it with orEqual). ok is false when a comparison cannot be
// made.
func inSeries(installed, base, limit string, orEqual bool) (inside, ok bool) {
	p := strings.Split(base, ".")
	last, err := strconv.ParseUint(p[len(p)-1], 10, 64)
	if err != nil || last == ^uint64(0) {
		return false, false
	}
	p[len(p)-1] = strconv.FormatUint(last+1, 10)
	lo, ok1 := compare(installed, base)
	hi, ok2 := version.Loose(installed, strings.Join(p, "."))
	if !ok1 || !ok2 {
		return false, false
	}
	if lo < 0 || hi >= 0 {
		return false, true
	}
	if limit == "" {
		return true, true
	}
	c, ok := version.Loose(installed, limit)
	if !ok {
		return false, false
	}
	return c < 0 || (orEqual && c == 0), true
}

// applyChanges starts from the range's own status and applies each change, in version order, at
// or below installed (PAN-OS fixes in hotfixes such as 11.2.4-h22, probe finding 10). A change that
// cannot be compared with installed makes the range not comparable.
func applyChanges(installed string, r Range) (string, bool) {
	changes := append([]Change(nil), r.Changes...)
	sort.SliceStable(changes, func(i, j int) bool {
		c, ok := version.Loose(changes[i].At, changes[j].At)
		return ok && c < 0
	})
	st := r.Status
	for _, ch := range changes {
		c, ok := version.Loose(installed, ch.At)
		if !ok {
			return "", false
		}
		if c >= 0 {
			st = ch.Status
		}
	}
	return st, true
}

// fixedFor is the smallest "unaffected" change above installed, else the range's lessThan (a
// lessThanOrEqual limit names the last affected version, not a fix).
func fixedFor(installed string, r Range, orEqual bool) string {
	best := ""
	for _, ch := range r.Changes {
		if ch.Status != "unaffected" {
			continue
		}
		if c, ok := version.Loose(ch.At, installed); !ok || c <= 0 {
			continue
		}
		if best == "" {
			best = ch.At
		} else if c, ok := version.Loose(ch.At, best); ok && c < 0 {
			best = ch.At
		}
	}
	if best != "" || orEqual {
		return best
	}
	return r.LessThan
}
