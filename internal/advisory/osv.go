package advisory

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/patchseer/patchseer/internal/version"
)

// OSVRef is one vulnerability a querybatch answer names: IDs only (probe finding 12).
type OSVRef struct{ ID, Modified string }

// OSVResult is one query's answer. No Vulns means answered with nothing found ("{}").
type OSVResult struct {
	Vulns         []OSVRef
	NextPageToken string
}

// ParseOSVBatch reads a querybatch answer: one result per query, in order. A count that is not
// queries is an error: the whole batch is then not checked, never read as "nothing found".
func ParseOSVBatch(body []byte, queries int) ([]OSVResult, error) {
	var doc struct {
		Results []struct {
			Vulns []struct {
				ID       string `json:"id"`
				Modified string `json:"modified"`
			} `json:"vulns"`
			NextPageToken string `json:"next_page_token"`
		} `json:"results"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, errors.New("osv: the batch answer is not JSON")
	}
	if len(doc.Results) != queries {
		return nil, fmt.Errorf("osv: %d results for %d queries", len(doc.Results), queries)
	}
	out := make([]OSVResult, len(doc.Results))
	for i, r := range doc.Results {
		var c cleaner
		out[i].NextPageToken = c.clean(r.NextPageToken)
		for _, v := range r.Vulns {
			out[i].Vulns = append(out[i].Vulns, OSVRef{ID: c.clean(v.ID), Modified: c.clean(v.Modified)})
		}
	}
	return out, nil
}

type OSVEvent struct{ Introduced, Fixed, LastAffected, Limit string }

type OSVRange struct {
	Type   string
	Events []OSVEvent
}

type OSVAffected struct {
	Ecosystem, Name string
	Ranges          []OSVRange
}

// OSVVuln is an OSV vulnerability's detail: its aliases and the ranges of each package it affects.
type OSVVuln struct {
	ID, Modified, Summary string
	Aliases               []string
	Withdrawn, Hidden     bool
	Affected              []OSVAffected
}

var ErrOSVNotFound = errors.New("osv: vulnerability not found")

// ParseOSVVuln reads one vulnerability. OSV answers an unknown ID with {"code":5,...}: that is
// ErrOSVNotFound.
func ParseOSVVuln(body []byte) (OSVVuln, error) {
	var doc struct {
		Code      int      `json:"code"`
		ID        string   `json:"id"`
		Modified  string   `json:"modified"`
		Summary   string   `json:"summary"`
		Aliases   []string `json:"aliases"`
		Withdrawn string   `json:"withdrawn"`
		Affected  []struct {
			Package struct {
				Ecosystem string `json:"ecosystem"`
				Name      string `json:"name"`
			} `json:"package"`
			Ranges []struct {
				Type   string `json:"type"`
				Events []struct {
					Introduced   string `json:"introduced"`
					Fixed        string `json:"fixed"`
					LastAffected string `json:"last_affected"`
					Limit        string `json:"limit"`
				} `json:"events"`
			} `json:"ranges"`
		} `json:"affected"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return OSVVuln{}, errors.New("osv: the vulnerability is not JSON")
	}
	if doc.Code == 5 {
		return OSVVuln{}, ErrOSVNotFound
	}
	if doc.ID == "" {
		return OSVVuln{}, errors.New("osv: no vulnerability ID")
	}
	var c cleaner
	v := OSVVuln{ID: c.clean(doc.ID), Modified: c.clean(doc.Modified), Summary: c.clean(doc.Summary), Withdrawn: doc.Withdrawn != ""}
	for _, a := range doc.Aliases {
		v.Aliases = append(v.Aliases, c.clean(a))
	}
	for _, a := range doc.Affected {
		af := OSVAffected{Ecosystem: c.clean(a.Package.Ecosystem), Name: c.clean(a.Package.Name)}
		for _, r := range a.Ranges {
			rg := OSVRange{Type: c.clean(r.Type)}
			for _, e := range r.Events {
				rg.Events = append(rg.Events, OSVEvent{Introduced: c.clean(e.Introduced), Fixed: c.clean(e.Fixed),
					LastAffected: c.clean(e.LastAffected), Limit: c.clean(e.Limit)})
			}
			af.Ranges = append(af.Ranges, rg)
		}
		v.Affected = append(v.Affected, af)
	}
	v.Hidden = c.hidden
	return v, nil
}

// Malicious: OSV's malicious-package records are MAL- IDs (probe finding 14), as the ID or an alias.
func (v OSVVuln) Malicious() bool {
	for _, id := range append([]string{v.ID}, v.Aliases...) {
		if strings.HasPrefix(id, "MAL-") {
			return true
		}
	}
	return false
}

var cveParts = regexp.MustCompile(`^CVE-(\d{4})-(\d{4,})$`)

// Key is the advisory key (spec §3.4): the lowest CVE among the ID and aliases (by year, then
// number), else the lowest GHSA, else the ID.
func (v OSVVuln) Key() string {
	ids := append([]string{v.ID}, v.Aliases...)
	best := ""
	for _, id := range ids {
		if cveParts.MatchString(id) && (best == "" || cveLess(id, best)) {
			best = id
		}
	}
	if best != "" {
		return best
	}
	for _, id := range ids {
		if strings.HasPrefix(id, "GHSA-") && (best == "" || id < best) {
			best = id
		}
	}
	if best != "" {
		return best
	}
	return v.ID
}

func cveLess(a, b string) bool {
	ma, mb := cveParts.FindStringSubmatch(a), cveParts.FindStringSubmatch(b)
	if ma[1] != mb[1] {
		return ma[1] < mb[1]
	}
	na, _ := strconv.ParseUint(ma[2], 10, 64)
	nb, _ := strconv.ParseUint(mb[2], 10, 64)
	return na < nb
}

// FixedFor lists the "fixed" events of the matching package: those above installed when they can
// be compared, all of them otherwise, sorted and distinct. A last_affected event names no fix. GIT
// ranges are commits, never a version to update to: they are not read.
func (v OSVVuln) FixedFor(ecosystem, name, installed string) []string {
	seen := map[string]bool{}
	var out []string
	for _, a := range v.Affected {
		if a.Ecosystem != ecosystem || !samePackage(ecosystem, a.Name, name) {
			continue
		}
		for _, r := range a.Ranges {
			if strings.EqualFold(r.Type, "GIT") {
				continue
			}
			for _, e := range r.Events {
				if e.Fixed == "" || seen[e.Fixed] {
					continue
				}
				if c, ok := version.Loose(e.Fixed, installed); ok && c <= 0 {
					continue
				}
				seen[e.Fixed] = true
				out = append(out, e.Fixed)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if c, ok := version.Loose(out[i], out[j]); ok {
			return c < 0
		}
		return out[i] < out[j]
	})
	return out
}

var pypiSeparators = regexp.MustCompile(`[-_.]+`)

// samePackage compares package names as the ecosystem does: PyPI names are case-insensitive and
// treat runs of "-", "_" and "." alike (PEP 503); other ecosystems compare exactly.
func samePackage(ecosystem, a, b string) bool {
	if ecosystem == "PyPI" {
		return pypiSeparators.ReplaceAllString(strings.ToLower(a), "-") == pypiSeparators.ReplaceAllString(strings.ToLower(b), "-")
	}
	return a == b
}

// ExtensionVerdict is the Chrome Web Store's answer about one extension (probe finding 16).
type ExtensionVerdict struct {
	ID, AppStatus, UpdateStatus                   string
	Malware, PolicyViolation, PotentiallyUnwanted bool
}

// ParseUpdateCheck reads the update-check answer: one <app> per ID, in order, with an optional
// <updatecheck> whose _malware, _policy_violation and _potentially_uws flags are "true" when set.
func ParseUpdateCheck(body []byte) ([]ExtensionVerdict, error) {
	var doc struct {
		Apps []struct {
			ID     string `xml:"appid,attr"`
			Status string `xml:"status,attr"`
			Update *struct {
				Status   string `xml:"status,attr"`
				Malware  string `xml:"_malware,attr"`
				Policy   string `xml:"_policy_violation,attr"`
				Unwanted string `xml:"_potentially_uws,attr"`
			} `xml:"updatecheck"`
		} `xml:"app"`
	}
	if err := xml.Unmarshal(body, &doc); err != nil {
		return nil, errors.New("update-check: the answer is not XML")
	}
	var out []ExtensionVerdict
	for _, a := range doc.Apps {
		var c cleaner
		v := ExtensionVerdict{ID: c.clean(a.ID), AppStatus: c.clean(a.Status)}
		if a.Update != nil {
			v.UpdateStatus = c.clean(a.Update.Status)
			v.Malware, v.PolicyViolation, v.PotentiallyUnwanted = a.Update.Malware == "true", a.Update.Policy == "true", a.Update.Unwanted == "true"
		}
		out = append(out, v)
	}
	return out, nil
}
