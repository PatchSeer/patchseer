package delivery

import (
	"cmp"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Talk is one new talk (spec §6.3): a talk that appears as several files (v1, v2, demo) is one.
type Talk struct {
	Title     string    // the first-seen file's itemTitle
	Source    string    // its source's name
	Link      string    // its link
	Published time.Time // the newest file's
	Files     int
}

var (
	talkExtension = regexp.MustCompile(`\.[a-z0-9]{1,4}$`)
	talkMarker    = regexp.MustCompile(`(?:[ _-]v\d+|\(v\d+\)|[ _-]demo|\(demo\))$`)
	talkSeparator = regexp.MustCompile(`[ _-]+`)
)

// talkKey is what the files of one talk share: the name percent-decoded and lower-cased, without a
// trailing "/", a final short extension, or trailing version and demo markers; runs of spaces,
// "-" and "_" become one space.
func talkKey(title string) string {
	s, err := url.PathUnescape(title)
	if err != nil {
		s = title
	}
	s = strings.TrimSuffix(strings.ToLower(s), "/")
	s = talkExtension.ReplaceAllString(s, "")
	for {
		s = strings.TrimRight(s, " -_")
		t := talkMarker.ReplaceAllString(s, "")
		if t == s {
			break
		}
		s = t
	}
	return strings.TrimSpace(talkSeparator.ReplaceAllString(s, " "))
}

// NewTalks groups the talks items by talkKey, newest first, then by title.
func NewTalks(items []PendingItem) []Talk {
	index := map[string]int{}
	var talks []Talk
	for _, it := range items {
		if it.Role != "talks" {
			continue
		}
		title := itemTitle(it)
		k := talkKey(title)
		i, ok := index[k]
		if !ok {
			i = len(talks)
			index[k] = i
			talks = append(talks, Talk{Title: title, Source: it.SourceName, Link: it.Link, Published: it.Published})
		}
		talks[i].Files++
		if it.Published.After(talks[i].Published) {
			talks[i].Published = it.Published
		}
	}
	slices.SortStableFunc(talks, func(a, b Talk) int {
		if c := b.Published.Compare(a.Published); c != 0 {
			return c
		}
		return cmp.Compare(a.Title, b.Title)
	})
	return talks
}
