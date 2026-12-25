package feeds

import (
	"strings"
	"time"
)

// zoneOffsets turns the zone abbreviations seen in real feeds into offsets. Go's time.Parse gives an
// UNKNOWN abbreviation a zero offset, so "19:18:33 PDT" would silently be 7 hours wrong (Security
// Now, probe 2026-10-15). An abbreviation not listed here makes the date unusable, never guessed.
var zoneOffsets = map[string]string{
	"GMT": "+0000", "UTC": "+0000", "UT": "+0000", "Z": "+0000",
	"EST": "-0500", "EDT": "-0400", "CST": "-0600", "CDT": "-0500",
	"MST": "-0700", "MDT": "-0600", "PST": "-0800", "PDT": "-0700",
	"BST": "+0100", "CET": "+0100", "CEST": "+0200", "AEST": "+1000", "AEDT": "+1100",
}

var layouts = []string{
	"Mon, 2 Jan 2006 15:04:05 -0700",
	"Mon, 2 Jan 2006 15:04 -0700",
	"2 Jan 2006 15:04:05 -0700",
	time.RFC3339, // also reads fractional seconds of any length
	"2006-01-02T15:04:05",
	"2006-01-02",
	"1/2/2006",
	"2006 Jan 02 15:04",
}

var minDate = time.Date(1995, 1, 1, 0, 0, 0, 0, time.UTC)

// futureSlack allows for date-only values and zones ahead of UTC.
const futureSlack = 36 * time.Hour

// ParseDate reads a date as feeds write it. It returns (fetched, false) when the text is empty,
// unparseable, uses an unknown zone abbreviation, is before 1995 (including the 0001-01-01
// placeholder) or is in the future: a forged date must not make a dead source look alive (§3.4).
func ParseDate(raw string, fetched time.Time) (time.Time, bool) {
	s := strings.Join(strings.Fields(raw), " ")
	if s == "" {
		return fetched, false
	}
	s, known := normalizeZone(s)
	if !known {
		return fetched, false
	}
	for _, l := range layouts {
		t, err := time.Parse(l, s)
		if err != nil {
			continue
		}
		t = t.UTC()
		if t.Before(minDate) || t.After(fetched.Add(futureSlack)) {
			return fetched, false
		}
		return t, true
	}
	return fetched, false
}

// normalizeZone replaces a trailing letters-only zone abbreviation with its numeric offset.
// It reports false for an abbreviation it does not know.
func normalizeZone(s string) (string, bool) {
	i := strings.LastIndexByte(s, ' ')
	if i < 0 {
		return s, true
	}
	tok := s[i+1:]
	for _, r := range tok {
		if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z') {
			return s, true // an offset, a clock time or a year: nothing to replace
		}
	}
	off, ok := zoneOffsets[strings.ToUpper(tok)]
	if !ok {
		return s, false
	}
	return s[:i+1] + off, true
}
