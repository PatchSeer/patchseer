// Package translate is the translation list (spec §6.2): one entry per installed program, mapping
// its Windows name to the names security databases use. Milestone 1 builds the list, validates it
// and measures coverage; milestone 3 matches with it.
package translate

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/patchseer/patchseer/internal/advisory"
	"github.com/patchseer/patchseer/internal/inventory"
)

type AdvisoryName struct {
	Vendor  string `json:"vendor"`
	Product string `json:"product"`
}

// KnownFix is the version that fixed a CVE, read from the program maker's own bulletin, for a record
// that gives no version PatchSeer can compare. It decides only there (match.settle).
type KnownFix struct {
	CVE   string `json:"cve"`
	Fixed string `json:"fixed"`
}

type Entry struct {
	Key           string         `json:"key"`
	WindowsNames  []string       `json:"windows_names,omitempty"`
	AdvisoryNames []AdvisoryName `json:"advisory_names,omitempty"`
	Keywords      []string       `json:"keywords,omitempty"`
	ExcludeWords  []string       `json:"exclude_words,omitempty"`
	Feeds         []string       `json:"feeds,omitempty"`
	VersionFrom   string         `json:"version_from,omitempty"` // registry | winget | appx
	Status        string         `json:"status"`                 // watched | ignored | draft
	Reason        string         `json:"reason,omitempty"`
	Confirmed     string         `json:"confirmed,omitempty"`
	FirstSeen     string         `json:"first_seen,omitempty"`
	WingetID      string         `json:"winget_id,omitempty"` // the winget package that updates it (report page)
	KnownFixes    []KnownFix     `json:"known_fixes,omitempty"`
	UpdateURL     string         `json:"update_url,omitempty"` // its maker's download page, offered when winget has no update (report page)
}

type Coverage struct {
	Watched      int `json:"watched"`
	Ignored      int `json:"ignored"`
	AutoIgnored  int `json:"auto_ignored"`
	NeedsMapping int `json:"needs_mapping"`
	// NewsOnly are watched entries with no advisory names: followed in the news, checked by no matcher.
	NewsOnly           int      `json:"news_only"`
	OldestUnmappedDays int      `json:"oldest_unmapped_days"`
	Unmapped           []string `json:"-"` // keys; kept out of status.json (they name software)
}

var (
	parenRe   = regexp.MustCompile(`\s*\([^()]*\)`)
	versionRe = regexp.MustCompile(`(?i)\s*\bv?\d+(\.\d+)+[+a-z0-9.-]*`)
	spaceRe   = regexp.MustCompile(`\s+`)
	// trailing separators left after a version is removed: space, hyphen, en dash (U+2013)
	trailingSeparators = " -" + string(rune(0x2013))
)

// Normalize strips version numbers, architecture and language tags, so an update keeps its key.
func Normalize(s string) string {
	s = strings.ToLower(s)
	for {
		t := parenRe.ReplaceAllString(s, "")
		if t == s {
			break
		}
		s = t
	}
	s = versionRe.ReplaceAllString(s, "")
	s = strings.TrimSpace(spaceRe.ReplaceAllString(s, " "))
	return strings.TrimSpace(strings.TrimRight(s, trailingSeparators))
}

func Key(name, publisher string) string { return Normalize(name) + "|" + Normalize(publisher) }

// needsEntry reports whether an item must be in the translation list, and whether a rule
// auto-ignores it (Microsoft Store components and frameworks are covered by MSRC; a package whose
// manifest allows external content stands in for a desktop program, whose own entry covers it:
// Question 48).
func needsEntry(it inventory.Item) (needs, autoIgnored bool) {
	switch it.Kind {
	case inventory.KindProgram:
		return true, false
	case inventory.KindStoreApp:
		if it.Extra["sparse"] == "1" {
			return false, true
		}
		if it.Extra["framework"] == "1" || strings.HasPrefix(strings.ToLower(it.Publisher), "microsoft") {
			return false, true
		}
		return true, false
	}
	return false, false
}

// AutoIgnored reports whether a rule keeps the item out of the translation list (a framework, a
// Microsoft Store component, a sparse package).
func AutoIgnored(it inventory.Item) bool {
	_, auto := needsEntry(it)
	return auto
}

var sdkComponent = regexp.MustCompile(`(?i)^(windows (sdk|software development kit|app certification kit|desktop extension sdk|iot extension sdk|mobile extension sdk|team extension sdk)|winrt intellisense|universal (crt|general midi)|vs_|vcpp_crt|kits configuration|application verifier|msi development tools|sdk arm64|diagnosticshub|microsoft visual studio (setup|installer))`)

// VocabularyFrom is the vendor/product names advisories use, from the cached KEV list and the
// stored CVE records' products (spec §6.2: "looked up in recent CVE vendor/product names"; no
// network, no AI): lower-cased and trimmed, a pair with either side empty or n/a dropped,
// deduplicated, sorted by vendor then product.
func VocabularyFrom(kev []advisory.KEVEntry, recs []advisory.CVERecord) []AdvisoryName {
	seen := map[AdvisoryName]bool{}
	var out []AdvisoryName
	add := func(vendor, product string) {
		n := AdvisoryName{Vendor: strings.ToLower(strings.TrimSpace(vendor)), Product: strings.ToLower(strings.TrimSpace(product))}
		if n.Vendor == "" || n.Product == "" || n.Vendor == "n/a" || n.Product == "n/a" || seen[n] {
			return
		}
		seen[n] = true
		out = append(out, n)
	}
	for _, k := range kev {
		add(k.Vendor, k.Product)
	}
	for _, r := range recs {
		for _, p := range r.Products {
			add(p.Vendor, p.Name)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Vendor != out[j].Vendor {
			return out[i].Vendor < out[j].Vendor
		}
		return out[i].Product < out[j].Product
	})
	return out
}

var vendorWord = regexp.MustCompile(`[a-z0-9]+`)

// words are a normalised name's [a-z0-9] runs of three letters or more.
func words(s string) map[string]bool {
	out := map[string]bool{}
	for _, w := range vendorWord.FindAllString(Normalize(s), -1) {
		if len(w) >= 3 {
			out[w] = true
		}
	}
	return out
}

// suggest is the advisory names a program's name matches in the vocabulary, exactly: the
// normalised name equals a pair's product, or its vendor and product together (CVE records split
// "GitHub Desktop" into the vendor GitHub and the product Desktop). Never a prefix: git never
// matches github desktop. When the candidates name several vendors, those sharing a word of three
// letters or more with the publisher are kept, if any does.
func suggest(name, publisher string, vocab []AdvisoryName) []AdvisoryName {
	n := Normalize(name)
	if n == "" {
		return nil
	}
	var cands []AdvisoryName
	vendors := map[string]bool{}
	for _, v := range vocab {
		if Normalize(v.Product) == n || Normalize(v.Vendor+" "+v.Product) == n {
			cands = append(cands, v)
			vendors[v.Vendor] = true
		}
	}
	if len(vendors) > 1 {
		pub := words(publisher)
		var kept []AdvisoryName
		for _, c := range cands {
			for w := range words(c.Vendor) {
				if pub[w] {
					kept = append(kept, c)
					break
				}
			}
		}
		if len(kept) > 0 {
			cands = kept
		}
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].Vendor != cands[j].Vendor {
			return cands[i].Vendor < cands[j].Vendor
		}
		return cands[i].Product < cands[j].Product
	})
	return slices.Compact(cands)
}

// Draft proposes entries for programs that have none yet. No AI: names are normalised and a plain
// rule suggests ignoring Microsoft developer components; with a vocabulary (VocabularyFrom), the
// advisory names the program's name matches are suggested. The user confirms every entry.
func Draft(items []inventory.Item, existing []Entry, today string, vocab []AdvisoryName) []Entry {
	have := map[string]bool{}
	for _, e := range existing {
		have[e.Key] = true
	}
	var out []Entry
	for _, it := range items {
		needs, _ := needsEntry(it)
		if !needs {
			continue
		}
		k := Key(it.Name, it.Publisher)
		if have[k] {
			continue
		}
		have[k] = true
		e := Entry{Key: k, WindowsNames: []string{it.Name}, Keywords: []string{Normalize(it.Name)},
			VersionFrom: "registry", Status: "draft", FirstSeen: today, Reason: "suggest watch"}
		if it.Kind == inventory.KindStoreApp {
			e.VersionFrom = "appx"
		}
		if sdkComponent.MatchString(it.Name) {
			e.Reason = "suggest ignore: Microsoft developer component (covered by MSRC / Windows Update)"
		}
		if names := suggest(it.Name, it.Publisher, vocab); len(names) > 0 {
			e.AdvisoryNames = names
			if e.Reason == "suggest watch" { // an ignore suggestion stands
				e.Reason = fmt.Sprintf("suggest watch: %d advisory name(s) found in the cached KEV list and CVE records", len(names))
			}
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// CoverageOf counts how many programs are watched, ignored or still need mapping, and how long
// the oldest unmapped one has waited (spec §6.2: more than 7 days = WARN).
func CoverageOf(items []inventory.Item, entries []Entry, firstSeen map[string]string, today time.Time) Coverage {
	byKey := map[string]Entry{}
	for _, e := range entries {
		byKey[e.Key] = e
	}
	var c Coverage
	counted := map[string]bool{}
	for _, it := range items {
		needs, auto := needsEntry(it)
		k := Key(it.Name, it.Publisher)
		if counted[k] {
			continue
		}
		if auto {
			counted[k] = true
			c.AutoIgnored++
			continue
		}
		if !needs {
			continue
		}
		counted[k] = true
		switch e, ok := byKey[k]; {
		case ok && e.Status == "watched" && len(e.AdvisoryNames) == 0:
			c.NewsOnly++
		case ok && e.Status == "watched":
			c.Watched++
		case ok && e.Status == "ignored":
			c.Ignored++
		default:
			c.NeedsMapping++
			c.Unmapped = append(c.Unmapped, k)
			if fs, ok := firstSeen[k]; ok {
				if d, err := time.Parse("2006-01-02", fs); err == nil {
					if days := int(today.Sub(d).Hours() / 24); days > c.OldestUnmappedDays {
						c.OldestUnmappedDays = days
					}
				}
			}
		}
	}
	return c
}

// Unchecked names the programs no matcher can check, by display name, each once and sorted: those
// CoverageOf counts in NeedsMapping and NewsOnly. An ignored one was the user's own choice.
func Unchecked(items []inventory.Item, entries []Entry) []string {
	checked := map[string]bool{}
	for _, e := range entries {
		if e.Status == "ignored" || e.Status == "watched" && len(e.AdvisoryNames) > 0 {
			checked[e.Key] = true
		}
	}
	var out []string
	for _, it := range items {
		k := Key(it.Name, it.Publisher)
		if needs, _ := needsEntry(it); !needs || checked[k] {
			continue
		}
		checked[k] = true
		out = append(out, it.Name)
	}
	slices.Sort(out)
	return out
}

// Load reads and validates config\translations.json. A missing file is not an error.
func Load(path string) ([]Entry, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var entries []Entry
	if err := json.Unmarshal(b, &entries); err != nil {
		return nil, fmt.Errorf("translations.json: %w", err)
	}
	seen := map[string]bool{}
	for i, e := range entries {
		where := fmt.Sprintf("translations.json entry %d (%q)", i, e.Key)
		if e.Key == "" || seen[e.Key] {
			return nil, fmt.Errorf("%s: missing or duplicate key", where)
		}
		seen[e.Key] = true
		switch e.Status {
		case "watched":
			if len(e.AdvisoryNames) == 0 && len(e.Keywords) == 0 && len(e.Feeds) == 0 {
				return nil, fmt.Errorf("%s: watched but has no advisory names, keywords or feeds", where)
			}
			if e.Confirmed == "" {
				return nil, fmt.Errorf("%s: watched but not confirmed", where)
			}
		case "ignored":
			if e.Reason == "" || e.Confirmed == "" {
				return nil, fmt.Errorf("%s: ignored needs a reason and a confirmation", where)
			}
		case "draft":
		default:
			return nil, fmt.Errorf("%s: unknown status %q", where, e.Status)
		}
	}
	return entries, nil
}
