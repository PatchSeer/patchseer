// Package sources is part 2 of the scanner (spec §5): the source list, fetching every due source,
// naming each failure by cause, and remembering per-source health between runs.
package sources

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/patchseer/patchseer/internal/feeds"
)

//go:embed sources.json
var embedded []byte

// Source is one entry of sources.json (spec §5.1).
type Source struct {
	ID              string       `json:"id"`
	Name            string       `json:"name"`
	Outlet          string       `json:"outlet"`
	URL             string       `json:"url"`
	Type            string       `json:"type"`
	Role            string       `json:"role"`
	Backbone        bool         `json:"backbone,omitempty"`
	Snapshot        bool         `json:"snapshot,omitempty"`
	FetchEveryHours int          `json:"fetch_every_hours,omitempty"`
	CadenceDays     int          `json:"cadence_days"`
	MinItems        int          `json:"min_items"`
	Licence         string       `json:"licence"`
	Parse           feeds.Config `json:"parse"`
	RedirectHosts   []string     `json:"redirect_hosts,omitempty"`
	NoConditional   bool         `json:"no_conditional,omitempty"`
	Repos           []string     `json:"repos,omitempty"`
	// GapFallback names another source that holds this one's history (the CVE delta keeps only
	// minutes; the daily deltaLog keeps about 30 days), so a cursor gap here is covered, not lost.
	GapFallback string `json:"gap_fallback,omitempty"`
	// CountOnly: the parsed items serve only this source's health, cursor and gap note, so none is
	// kept after Collect (the 25 MB delta log; peak memory, spec §9, Question 31).
	CountOnly bool `json:"count_only,omitempty"`
	// WhenInstalled records which installed product a product-specific source is about, or which
	// setting chooses it (a phone bulletin, or always_fetch); RepoWhenInstalled does the same per repo
	// (github_advisories only). Only a setting leaves a source out of a fetch (FetchList); the
	// installed products serve matching (GateItems).
	WhenInstalled     *Gate           `json:"when_installed,omitempty"`
	RepoWhenInstalled map[string]Gate `json:"repo_when_installed,omitempty"`
	// Finding makes a gated product feed's new items "possibly" notices (milestone 3c, Question
	// 38). The rules are data here because product words may not appear in program code.
	Finding *FeedFinding `json:"finding,omitempty"`
}

// Decides reports whether the source's items can become findings. The others feed the news lists only:
// losing one hides news, never a flaw in something that is installed.
func (s Source) Decides() bool { return s.Role == "exact" || s.Backbone || s.Finding != nil }

// NamesProduct reports whether the source's ID can tell which product this PC has: it is gated, by more
// than being off until always_fetch lists it.
func (s Source) NamesProduct() bool {
	return s.WhenInstalled != nil && !reflect.DeepEqual(*s.WhenInstalled, Gate{Setting: "always_fetch"})
}

// FeedFinding says how a product feed's item becomes a notice: KeyPattern's first match in the
// title is its key (else the item's ID), and with NeedsPattern set only an item whose title or
// summary matches it counts.
type FeedFinding struct {
	KeyPattern   string `json:"key_pattern"`
	NeedsPattern string `json:"needs_pattern,omitempty"`
}

var (
	idRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	repoRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	roles  = map[string]bool{"exact": true, "mention": true, "headline": true, "notice": true, "talks": true}
)

// Load returns the source list embedded at build time (spec §3.3).
func Load() ([]Source, error) { return Parse(embedded) }

// Parse reads and validates a source list. Unknown fields are refused, so no entry can carry a
// User-Agent or header override (spec §5.1: the honesty rule cannot be bypassed per source).
func Parse(b []byte) ([]Source, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var doc struct {
		Schema  string   `json:"schema"`
		Sources []Source `json:"sources"`
	}
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("sources.json: %w", err)
	}
	if doc.Schema != "patchseer-sources@1" {
		return nil, fmt.Errorf("sources.json: unknown schema %q", doc.Schema)
	}
	if len(doc.Sources) == 0 {
		return nil, errors.New("sources.json: no sources")
	}
	seen := map[string]bool{}
	for i := range doc.Sources {
		s := &doc.Sources[i]
		if s.FetchEveryHours == 0 {
			s.FetchEveryHours = 6
		}
		if err := s.validate(); err != nil {
			return nil, fmt.Errorf("sources.json entry %d (%s): %w", i, s.ID, err)
		}
		if seen[s.ID] {
			return nil, fmt.Errorf("sources.json: duplicate id %q", s.ID)
		}
		seen[s.ID] = true
	}
	for _, s := range doc.Sources {
		if s.GapFallback != "" && (!seen[s.GapFallback] || s.GapFallback == s.ID) {
			return nil, fmt.Errorf("sources.json: %s: gap_fallback %q is not another source", s.ID, s.GapFallback)
		}
	}
	return doc.Sources, nil
}

func (s Source) validate() error {
	switch {
	case !idRe.MatchString(s.ID):
		return errors.New("bad id")
	case s.Name == "" || s.Outlet == "":
		return errors.New("name and outlet are required")
	case !feeds.Types[s.Type]:
		return fmt.Errorf("unknown or not-yet-supported type %q", s.Type)
	case !roles[s.Role]:
		return fmt.Errorf("unknown role %q", s.Role)
	case s.Licence == "":
		return errors.New(`licence is required ("unknown" is allowed)`)
	case s.MinItems < 0 || s.CadenceDays < 0 || s.FetchEveryHours < 1:
		return errors.New("negative limits")
	}
	u, err := url.Parse(s.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("url must be https://")
	}
	if net.ParseIP(u.Hostname()) != nil {
		return errors.New("url must not be an IP address")
	}
	if s.Type == "github_advisories" {
		if len(s.Repos) == 0 || !strings.Contains(s.URL, "{repo}") {
			return errors.New("github_advisories needs repos and a url containing {repo}")
		}
		for _, r := range s.Repos {
			if !repoRe.MatchString(r) {
				return fmt.Errorf("bad repo %q", r)
			}
		}
	} else if len(s.Repos) > 0 {
		return errors.New("repos are only for github_advisories")
	}
	for _, h := range s.RedirectHosts {
		if h == "" || strings.ContainsAny(h, "/:@") {
			return fmt.Errorf("bad redirect host %q", h)
		}
	}
	if s.WhenInstalled != nil {
		if s.Type == "github_advisories" {
			return errors.New("github_advisories gates go per repo (repo_when_installed), not on the source")
		}
		if err := s.WhenInstalled.validate(); err != nil {
			return fmt.Errorf("when_installed: %w", err)
		}
		if len(s.WhenInstalled.AdvisoryPackages) > 0 {
			return errors.New("advisory_packages is only for a repo_when_installed gate")
		}
	}
	if s.Finding != nil {
		if s.WhenInstalled == nil {
			return errors.New("finding is only for a source with when_installed")
		}
		if s.Finding.KeyPattern == "" {
			return errors.New("finding needs a key_pattern")
		}
		for _, p := range []string{s.Finding.KeyPattern, s.Finding.NeedsPattern} {
			if len(p) > 200 {
				return errors.New("a finding pattern is over 200 characters")
			}
			if _, err := regexp.Compile(p); err != nil {
				return errors.New("a finding pattern does not compile")
			}
		}
	}
	if len(s.RepoWhenInstalled) > 0 && s.Type != "github_advisories" {
		return errors.New("repo_when_installed is only for github_advisories")
	}
	for r, g := range s.RepoWhenInstalled {
		if !repoGateKey.MatchString(r) {
			return fmt.Errorf(`repo_when_installed key %q must be "<owner>/<repo>" or "<owner>/<repo>#<label>" (label in lower case)`, r)
		}
		if !slices.Contains(s.Repos, RepoOf(r)) {
			return fmt.Errorf("repo_when_installed names %q, which is not in repos", r)
		}
		if err := g.validate(); err != nil {
			return fmt.Errorf("repo_when_installed %q: %w", r, err)
		}
	}
	return nil
}
