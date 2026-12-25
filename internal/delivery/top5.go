package delivery

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
)

// Story is one news story as the headline outlets told it (spec §6.3): several items joined by a
// shared CVE ID or similar titles.
type Story struct {
	Title   string   // the earliest-published item's (ties: the first added)
	Outlets []string // distinct, sorted: one vote each
	Links   []string // one per outlet, in Outlets order: that outlet's earliest item's link
	CVEs    []string // upper-cased, sorted
	Newest  time.Time
	Items   int // headline items joined into the story (a guard's measure: the digest shows outlets)
}

// Question 68: "half the remaining words" is half of the shorter title's, and a title with fewer
// than minTitleWords remaining words is too short to compare: it groups by CVE only.
const topStories, minTitleWords = 5, 4

var stopwords = map[string]bool{}

func init() {
	for _, w := range strings.Fields(`a an the of in on at to for and or but with from by as is are was were be been
		has have had do does did not no new says said after over into under than that this these those it its their
		his her you your how why what when who will can could may might more most also about up out just via amid against`) {
		stopwords[w] = true
	}
}

var cvePattern = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,}\b`)

// titleWords is a title as compared: CVE IDs removed first (they are cveIDs' to compare, else two
// titles naming one CVE are "similar" by its digits), lower-cased, split on anything that is not a
// letter or digit, words under three letters and stopwords dropped; each once, sorted.
func titleWords(title string) []string {
	title = strings.ToLower(cvePattern.ReplaceAllString(title, " "))
	words := strings.FieldsFunc(title, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	var out []string
	for _, w := range words {
		if len([]rune(w)) >= 3 && !stopwords[w] {
			out = append(out, w)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// cveIDs is every CVE ID a title names, upper-cased, sorted, each once.
func cveIDs(title string) []string {
	var ids []string
	for _, m := range cvePattern.FindAllString(title, -1) {
		ids = append(ids, strings.ToUpper(m))
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// similar: both titles have at least minTitleWords words, and the words they share are at least
// half of the shorter title's. Both lists are sorted.
func similar(a, b []string) bool {
	if len(a) < minTitleWords || len(b) < minTitleWords {
		return false
	}
	shared := 0
	for _, w := range a {
		if _, ok := slices.BinarySearch(b, w); ok {
			shared++
		}
	}
	return shared*2 >= min(len(a), len(b))
}

// TopStories groups the headline items into stories (a shared CVE ID or similar titles, joined
// transitively) and returns the n with the most distinct outlets, then the newest, then by title.
// Only role "headline" votes, once per outlet.
func TopStories(items []PendingItem, n int) []Story {
	var heads []PendingItem
	for _, it := range items {
		if it.Role == "headline" {
			heads = append(heads, it)
		}
	}
	words := make([][]string, len(heads))
	cves := make([][]string, len(heads))
	for i, it := range heads {
		title := itemTitle(it)
		words[i], cves[i] = titleWords(title), cveIDs(title)
	}
	parent := make([]int, len(heads))
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(i int) int {
		for parent[i] != i {
			parent[i] = parent[parent[i]]
			i = parent[i]
		}
		return i
	}
	for i := range heads {
		for j := i + 1; j < len(heads); j++ {
			if shareAny(cves[i], cves[j]) || similar(words[i], words[j]) {
				parent[find(j)] = find(i)
			}
		}
	}
	groups := map[int][]int{}
	var roots []int
	for i := range heads {
		r := find(i)
		if _, ok := groups[r]; !ok {
			roots = append(roots, r)
		}
		groups[r] = append(groups[r], i)
	}
	var stories []Story
	for _, r := range roots {
		stories = append(stories, story(heads, cves, groups[r]))
	}
	slices.SortStableFunc(stories, func(a, b Story) int {
		if c := cmp.Compare(len(b.Outlets), len(a.Outlets)); c != 0 {
			return c
		}
		if c := b.Newest.Compare(a.Newest); c != 0 {
			return c
		}
		return cmp.Compare(a.Title, b.Title)
	})
	if len(stories) > n {
		stories = stories[:n]
	}
	return stories
}

func shareAny(a, b []string) bool {
	for _, x := range a {
		if _, ok := slices.BinarySearch(b, x); ok {
			return true
		}
	}
	return false
}

func story(heads []PendingItem, cves [][]string, members []int) Story {
	var s Story
	var first PendingItem
	earliest := map[string]PendingItem{} // outlet -> its earliest item
	for k, i := range members {
		it := heads[i]
		if k == 0 || it.Published.Before(first.Published) {
			first = it
		}
		if e, ok := earliest[it.Outlet]; !ok || it.Published.Before(e.Published) {
			earliest[it.Outlet] = it
		}
		if it.Published.After(s.Newest) {
			s.Newest = it.Published
		}
		s.CVEs = append(s.CVEs, cves[i]...)
	}
	s.Title, s.Items = itemTitle(first), len(members)
	for o := range earliest {
		s.Outlets = append(s.Outlets, o)
	}
	slices.Sort(s.Outlets)
	for _, o := range s.Outlets {
		if l := earliest[o].Link; l != "" {
			s.Links = append(s.Links, l)
		}
	}
	slices.Sort(s.CVEs)
	s.CVEs = slices.Compact(s.CVEs)
	return s
}
