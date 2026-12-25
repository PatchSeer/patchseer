package feeds

import (
	"testing"
	"time"
)

var fetched = time.Date(2026, 10, 16, 1, 0, 0, 0, time.UTC)

func TestParseDateRealFormats(t *testing.T) {
	utc := func(s string) time.Time { v, _ := time.Parse(time.RFC3339Nano, s); return v }
	cases := []struct {
		raw   string
		want  time.Time
		dated bool
	}{
		{"Tue, 13 Oct 2026 19:18:33 PDT", utc("2026-10-14T02:18:33Z"), true}, // Security Now
		{"Thu, 15 Oct 2026 16:25:04 -0400", utc("2026-10-15T20:25:04Z"), true},
		{"Thu, 15 Oct 2026 20:46:00 GMT", utc("2026-10-15T20:46:00Z"), true},
		{"Wed, 14 Oct 2026 15:35:49 +1100", utc("2026-10-14T04:35:49Z"), true}, // Risky Business
		{"   Fri, 16 Oct 2026 00:30:04 +0000", utc("2026-10-16T00:30:04Z"), true}, // SANS leading spaces
		{"2026-10-15T16:00:00.000-07:00", utc("2026-10-15T23:00:00Z"), true},
		{"2026-10-15T17:00:11.2795Z", utc("2026-10-15T17:00:11.2795Z"), true},
		{"2026-10-15", utc("2026-10-15T00:00:00Z"), true},
		{"10/15/2026", utc("2026-10-15T00:00:00Z"), true}, // RemovedPackages M/D/YYYY
		{"2/26/2025", utc("2025-02-26T00:00:00Z"), true},
		{"2026 Oct 05 14:41", utc("2026-10-05T14:41:00Z"), true}, // media.defcon.org listing
		{"Mon, 01 Jan 0001 00:00:00 +0000", fetched, false},     // Embrace The Red placeholder
		{"Thu, 15 Oct 2026 10:00:00 XYZ", fetched, false},       // unknown abbreviation: never guess
		{"2031-01-01", fetched, false},                          // future
		{"1994-12-31", fetched, false},                          // before 1995
		{"", fetched, false},
		{"not a date", fetched, false},
	}
	for _, c := range cases {
		got, ok := ParseDate(c.raw, fetched)
		if !got.Equal(c.want) || ok != c.dated {
			t.Errorf("ParseDate(%q) = %v,%v want %v,%v", c.raw, got, ok, c.want, c.dated)
		}
	}
}
