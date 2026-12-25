// Package version compares versions honestly: ok false means "not comparable", which every caller
// turns into "possibly affected", never "not affected".
package version

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

var dotted = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*$`)

// Dotted compares two dotted numbers (Windows builds, browser versions) part by part as unsigned
// integers; a missing part counts as 0. Anything else, or a part over 64 bits, is not comparable.
func Dotted(a, b string) (cmp int, ok bool) {
	if !dotted.MatchString(a) || !dotted.MatchString(b) {
		return 0, false
	}
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y uint64
		var err error
		if i < len(pa) {
			if x, err = strconv.ParseUint(pa[i], 10, 64); err != nil {
				return 0, false
			}
		}
		if i < len(pb) {
			if y, err = strconv.ParseUint(pb[i], 10, 64); err != nil {
				return 0, false
			}
		}
		switch {
		case x < y:
			return -1, true
		case x > y:
			return 1, true
		}
	}
	return 0, true
}

var letterNumber = regexp.MustCompile(`^([A-Za-z]+)([0-9]+)$`)

// Loose compares versions as vendors write them ("17.1", "11.2.4-h22", "v1.2.3", "2.0.0-rc1"): a
// leading v is dropped and build metadata after "+" ignored; the rest is a dotted base and, after
// the first "-", a suffix. Different bases decide. Equal bases compare equal with no suffix or
// equal suffixes, and by number when both suffixes are the same letters followed by digits ("h21"
// against "h22"). Anything else is not comparable: a release against its hotfix ("11.2.4" against
// "11.2.4-h22") is not guessed, because semantic versioning and PAN-OS order them oppositely.
func Loose(a, b string) (cmp int, ok bool) {
	ba, sa := split(a)
	bb, sb := split(b)
	c, ok := Dotted(ba, bb)
	if !ok {
		return 0, false
	}
	if c != 0 {
		return c, true
	}
	if sa == sb {
		return 0, true
	}
	ma, mb := letterNumber.FindStringSubmatch(sa), letterNumber.FindStringSubmatch(sb)
	if ma == nil || mb == nil || ma[1] != mb[1] {
		return 0, false
	}
	return Dotted(ma[2], mb[2])
}

func split(v string) (base, suffix string) {
	v = strings.TrimPrefix(strings.TrimPrefix(v, "v"), "V")
	v, _, _ = strings.Cut(v, "+")
	base, suffix, _ = strings.Cut(v, "-")
	return windowsTail.ReplaceAllString(base, ".$1"), suffix
}

// windowsTail is Git for Windows' release tail: v2.54.0.windows.1 is the registry's 2.54.0.1.
var windowsTail = regexp.MustCompile(`\.windows\.([0-9]+)$`)

// rangeVersion is a version as a range names it: digits and dots, an optional leading v, and an
// optional .windows.N tail.
var rangeVersion = regexp.MustCompile(`^v?[0-9]+(\.[0-9]+)*(\.windows\.[0-9]+)?$`)

// comparator is one condition of a range: op is <, <=, >, >= or =, v a plain dotted number, raw
// the version as written, and named whether it came from a ^ or >= comparator (LowerBound's
// candidates).
type comparator struct {
	op, v, raw string
	named      bool
}

func (c comparator) holds(installed string) (bool, bool) {
	r, ok := Dotted(installed, c.v)
	if !ok {
		return false, false
	}
	switch c.op {
	case "<":
		return r < 0, true
	case "<=":
		return r <= 0, true
	case ">":
		return r > 0, true
	case ">=":
		return r >= 0, true
	default:
		return r == 0, true
	}
}

// norm turns a range version into a plain dotted number.
func norm(v string) (string, bool) {
	if !rangeVersion.MatchString(v) {
		return "", false
	}
	return windowsTail.ReplaceAllString(strings.TrimPrefix(v, "v"), ".$1"), true
}

// next returns v's first n parts with the last one raised by one (the series' upper bound).
func next(v string, n int) (string, bool) {
	p := strings.Split(v, ".")
	for len(p) < n {
		p = append(p, "0")
	}
	p = p[:n]
	x, err := strconv.ParseUint(p[n-1], 10, 64)
	if err != nil || x == ^uint64(0) {
		return "", false
	}
	p[n-1] = strconv.FormatUint(x+1, 10)
	return strings.Join(p, "."), true
}

// parseRange reads a range expression into its ||-separated groups of comparators; ok is false
// for any token outside the known forms and for an empty group.
func parseRange(expr string) ([][]comparator, bool) {
	var groups [][]comparator
	for _, g := range strings.Split(expr, "||") {
		toks := strings.FieldsFunc(g, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
		if len(toks) == 0 {
			return nil, false
		}
		var cs []comparator
		for i := 0; i < len(toks); i++ {
			t := toks[i]
			op := ""
			if t == "through" {
				op, t = "<=", ""
			} else {
				for _, o := range []string{"<=", ">=", "<", ">", "=", "^"} {
					if strings.HasPrefix(t, o) {
						op, t = o, t[len(o):]
						break
					}
				}
			}
			if op != "" && t == "" {
				if i+1 >= len(toks) {
					return nil, false
				}
				i++
				t = toks[i]
			}
			if op == "" && len(t) > 2 && (strings.HasSuffix(t, ".x") || strings.HasSuffix(t, ".X") || strings.HasSuffix(t, ".*")) {
				lo, ok := norm(t[:len(t)-2])
				if !ok {
					return nil, false
				}
				hi, ok := next(lo, len(strings.Split(lo, ".")))
				if !ok {
					return nil, false
				}
				cs = append(cs, comparator{op: ">=", v: lo, raw: t}, comparator{op: "<", v: hi, raw: t})
				continue
			}
			v, ok := norm(t)
			if !ok {
				return nil, false
			}
			switch op {
			case "":
				cs = append(cs, comparator{op: "=", v: v, raw: t})
			case "^":
				n := 1
				if p := strings.Split(v, "."); p[0] == "0" && len(p) > 1 {
					n = 2
				}
				hi, ok := next(v, n)
				if !ok {
					return nil, false
				}
				cs = append(cs, comparator{op: ">=", v: v, raw: t, named: true}, comparator{op: "<", v: hi, raw: t})
			default:
				cs = append(cs, comparator{op: op, v: v, raw: t, named: op == ">="})
			}
		}
		groups = append(groups, cs)
	}
	return groups, true
}

// Satisfies reports whether an installed version is inside a range expression as GitHub
// advisories and the Node.js security index write them: ||-separated groups (any one holding),
// each a list of comparators separated by commas or spaces (all holding). A comparator is <, <=,
// >, >= or = with a version, "through V" (inclusive), ^V (up to the next first number, or the
// next second number when the first is 0), a series V.x / V.X / V.*, or a bare version. ok is
// false for any other token, an empty group, or an installed version that is not a plain dotted
// number: a range that cannot be read is never "not affected".
func Satisfies(installed, expr string) (in, ok bool) {
	if !dotted.MatchString(installed) {
		return false, false
	}
	groups, ok := parseRange(expr)
	if !ok {
		return false, false
	}
	for _, g := range groups {
		all := true
		for _, c := range g {
			h, ok := c.holds(installed)
			if !ok {
				return false, false
			}
			all = all && h
		}
		in = in || all
	}
	return in, true
}

// LowerBound returns the smallest version a ^ or >= comparator of expr names whose first number
// is the installed version's, else the smallest any of them names, as written; "" when there is
// none or expr cannot be read. (The Node.js index's "patched" field names fixes this way.)
func LowerBound(installed, expr string) string {
	groups, ok := parseRange(expr)
	if !ok {
		return ""
	}
	first, _, _ := strings.Cut(installed, ".")
	var same, any *comparator
	for _, g := range groups {
		for i := range g {
			c := &g[i]
			if !c.named {
				continue
			}
			if any == nil || less(c.v, any.v) {
				any = c
			}
			f, _, _ := strings.Cut(c.v, ".")
			if r, ok := Dotted(f, first); ok && r == 0 && (same == nil || less(c.v, same.v)) {
				same = c
			}
		}
	}
	switch {
	case same != nil:
		return same.raw
	case any != nil:
		return any.raw
	}
	return ""
}

func less(a, b string) bool {
	r, ok := Dotted(a, b)
	return ok && r < 0
}

// OpenEndedMatch reports whether installed satisfies a group of expr that has no upper bound.
// A group with `<`, `<=` or `=` has a ceiling, and a version inside such a group is not open-ended
// even when another group of the same expression is. A range that cannot be read is not open-ended:
// the caller already treats that as not comparable.
func OpenEndedMatch(installed, expr string) bool {
	if !dotted.MatchString(installed) {
		return false
	}
	groups, ok := parseRange(expr)
	if !ok {
		return false
	}
	open, bounded := false, false
	for _, g := range groups {
		if !groupMatches(installed, g) {
			continue
		}
		if hasCeiling(g) {
			bounded = true
		} else {
			open = true
		}
	}
	return open && !bounded
}

func groupMatches(installed string, g []comparator) bool {
	for _, c := range g {
		holds, ok := c.holds(installed)
		if !ok || !holds {
			return false
		}
	}
	return true
}

func hasCeiling(g []comparator) bool {
	for _, c := range g {
		if c.op == "<" || c.op == "<=" || c.op == "=" {
			return true
		}
	}
	return false
}

// PatchVerdict is how a GitHub patched_versions list applies to one installed version.
type PatchVerdict int

const (
	// PatchAffected: the install is still inside the open range. Fixed, when set, is the version
	// to name in "Update to ... or later".
	PatchAffected PatchVerdict = iota
	// PatchClear: the install is at or past the applicable patched version.
	PatchClear
	// PatchUnknown: the list cannot be read, or the install sits between two patched lines.
	PatchUnknown
)

// patchedSpec is one alternative of a patched_versions list: an optional >= or >, a version
// (optional v, optional .windows.N) and an optional prerelease suffix.
var patchedSpec = regexp.MustCompile(`^(>=|>)?\s*(v?[0-9]+(?:\.[0-9]+)*(?:\.windows\.[0-9]+)?)(-[0-9A-Za-z.]+)?$`)

type patchFloor struct {
	raw, dotted string
	strict, pre bool
}

// PatchedVerdict reads a GitHub patched_versions list. It is not a vulnerable_version_range:
// a bare version is the first fixed release (that version and later), and a comma or " or "
// separates release lines rather than requiring every comparator at once.
//
// The install is clear when it is at or past the floor on its own line (20.10.24 is clear of
// `>= 20.10.24` even though it is below `>= 23.0.3`), or at or past the highest floor (later
// releases carry that fix: 29.9.3 is clear of 23.0.3). A version below every floor is still
// affected; the named fix is the highest floor, because everything at or past it is clear, which
// "or later" requires. A version that falls between two lines and sits on neither is not
// comparable. The list does not mark that line fixed, and once the lines diverge it also does not
// mean every version above the lower floor is still affected. Calling it affected is the false
// alarm this exists to stop; calling it clear would hide a line the advisory never marked fixed.
func PatchedVerdict(installed, patched string) (PatchVerdict, string) {
	patched = strings.TrimSpace(patched)
	if patched == "" || noPatchListed(patched) {
		return PatchAffected, ""
	}
	floors, ok := parsePatchFloors(patched)
	if !ok || len(floors) == 0 {
		return PatchUnknown, ""
	}
	sort.SliceStable(floors, func(i, j int) bool {
		if c, good := Dotted(floors[i].dotted, floors[j].dotted); good && c != 0 {
			return c < 0
		}
		if floors[i].pre != floors[j].pre {
			return floors[i].pre // a prerelease sorts before the plain release of the same base
		}
		return false
	})
	hi := floors[len(floors)-1]
	if past, _ := hi.covers(installed); past {
		return PatchClear, ""
	}
	var on []patchFloor
	for _, f := range floors {
		if onPatchLine(installed, f.dotted) {
			on = append(on, f)
		}
	}
	if len(on) > 0 {
		f := on[len(on)-1]
		past, unknown := f.covers(installed)
		switch {
		case unknown:
			return PatchUnknown, ""
		case past:
			return PatchClear, ""
		default:
			return PatchAffected, f.raw
		}
	}
	if c, good := Dotted(installed, floors[0].dotted); good && c < 0 {
		return PatchAffected, hi.raw
	}
	return PatchUnknown, ""
}

// covers reports whether installed is at or past this floor. A prerelease floor does not decide
// a release of the same base: the two are not ordered.
func (f patchFloor) covers(installed string) (past, unknown bool) {
	c, ok := Dotted(installed, f.dotted)
	if !ok {
		return false, true
	}
	switch {
	case c > 0:
		return true, false
	case c < 0:
		return false, false
	case f.pre:
		return false, true
	case f.strict:
		return false, false
	default:
		return true, false
	}
}

// onPatchLine: the floor's components except its last are the release line (20.10 for 20.10.24,
// 23.0 for 23.0.3). A single-component floor is its own line.
func onPatchLine(installed, floor string) bool {
	ip, fp := strings.Split(installed, "."), strings.Split(floor, ".")
	if len(fp) > 1 {
		fp = fp[:len(fp)-1]
	}
	if len(ip) < len(fp) {
		return false
	}
	for i := range fp {
		if ip[i] != fp[i] {
			return false
		}
	}
	return true
}

func parsePatchFloors(patched string) ([]patchFloor, bool) {
	patched = strings.ReplaceAll(patched, " or ", ",")
	var floors []patchFloor
	for _, part := range strings.Split(patched, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, false
		}
		m := patchedSpec.FindStringSubmatch(part)
		if m == nil {
			return nil, false
		}
		dotted, ok := norm(m[2])
		if !ok {
			return nil, false
		}
		floors = append(floors, patchFloor{
			raw: m[2] + m[3], dotted: dotted, strict: m[1] == ">", pre: m[3] != "",
		})
	}
	return floors, true
}

func noPatchListed(s string) bool {
	s = strings.ToLower(strings.Join(strings.Fields(s), " "))
	switch s {
	case "none", "unpatched", "none / unpatched", "n/a", "na":
		return true
	}
	return false
}
