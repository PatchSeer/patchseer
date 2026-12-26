package translate

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// sharedList is the list of common programs every PatchSeer ships with (sharing design §3.6), in the
// shape of config\translations.json. It says nothing about whose PC it was made on.
//
//go:embed shared.json
var sharedList []byte

// Shared is the shipped list, checked.
func Shared() ([]Entry, error) { return parseShared(sharedList) }

var (
	cveID        = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
	plainVersion = regexp.MustCompile(`^[0-9]+(\.[0-9]+)+$`)
)

func parseShared(b []byte) ([]Entry, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var entries []Entry
	if err := dec.Decode(&entries); err != nil {
		return nil, fmt.Errorf("shared list: %w", err)
	}
	if len(entries) == 0 {
		return nil, errors.New("shared list: empty")
	}
	seen := map[string]bool{}
	for _, e := range entries {
		bad := func(why string) ([]Entry, error) { return nil, fmt.Errorf("shared list: %q: %s", e.Key, why) }
		name, publisher, two := strings.Cut(e.Key, "|")
		switch {
		case !two || Key(name, publisher) != e.Key:
			return bad("the key is not a normalised name and publisher")
		case seen[e.Key]:
			return bad("listed twice")
		case e.Reason != "" || e.Confirmed != "" || e.FirstSeen != "":
			return bad("holds a note about one PC")
		case e.Status == "watched" && len(e.AdvisoryNames) == 0:
			return bad("watched without the names advisories use")
		case e.Status != "watched" && e.Status != "ignored":
			return bad("must be watched or ignored")
		}
		for _, n := range e.AdvisoryNames {
			if strings.TrimSpace(n.Vendor) == "" || strings.TrimSpace(n.Product) == "" {
				return bad("an empty advisory name")
			}
		}
		for _, f := range e.KnownFixes {
			if !cveID.MatchString(f.CVE) || !plainVersion.MatchString(f.Fixed) {
				return bad("a known fix needs a CVE number and a plain version")
			}
		}
		if e.UpdateURL != "" {
			if u, err := url.Parse(e.UpdateURL); err != nil || u.Scheme != "https" || u.Host == "" || e.WingetID == "" {
				return bad("the update page must be https, beside a winget package")
			}
		}
		seen[e.Key] = true
	}
	return entries, nil
}

// merge is the user's own entries, then every shared one they have no confirmed entry for. A draft
// was never confirmed, so it hides nothing. The known fixes are facts, not a choice: an own entry that has
// none takes the shared entry's.
func merge(own, shared []Entry) []Entry {
	have := map[string]Entry{}
	for _, e := range shared {
		have[e.Key] = e
	}
	var out []Entry
	decided := map[string]bool{}
	for _, e := range own {
		s, both := have[e.Key]
		if e.Status == "draft" && both {
			continue
		}
		if e.KnownFixes == nil {
			e.KnownFixes = s.KnownFixes
		}
		decided[e.Key] = true
		out = append(out, e)
	}
	for _, e := range shared {
		if !decided[e.Key] {
			out = append(out, e)
		}
	}
	return out
}

// LoadMerged is the list a run uses: the user's config\translations.json over the shared one, entry by
// entry. When the user's file cannot be used, the error says so and the shared entries still come back.
func LoadMerged(path string) ([]Entry, error) {
	shared, err := Shared()
	if err != nil {
		return nil, err // a test pins the shipped list, so a release never gets here
	}
	own, err := Load(path)
	return merge(own, shared), err
}
