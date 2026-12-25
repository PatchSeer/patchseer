package advisory

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"
)

// ghsaID is a GitHub advisory identifier.
var ghsaID = regexp.MustCompile(`^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$`)

// GHSA is one advisory of a repository's GitHub security advisory list (spec §5.2). The version
// words are kept as written: version.Satisfies decides what they mean.
type GHSA struct {
	ID, CVE, Severity, Published, URL, Summary string
	Withdrawn, Hidden                          bool
	Vulns                                      []GHSAVuln
}

// GHSAVuln is one vulnerable package of an advisory: its ecosystem (lower-cased), name, vulnerable
// range and patched versions.
type GHSAVuln struct {
	Ecosystem, Package, Range, Patched string
}

// ParseGHSA reads a repository's advisory list, in the list's order. The body must be a JSON
// array: a rate-limit answer is an object and is an error, never "no advisories". An entry whose
// ID is not a GHSA ID is counted in bad and never kept; a CVE ID that is not one is dropped.
func ParseGHSA(body []byte) (advisories []GHSA, bad int, err error) {
	if t := bytes.TrimSpace(body); len(t) == 0 || t[0] != '[' {
		return nil, 0, errors.New("github advisories: not a list")
	}
	var list []struct {
		ID        string `json:"ghsa_id"`
		CVE       string `json:"cve_id"`
		Severity  string `json:"severity"`
		Published string `json:"published_at"`
		Withdrawn string `json:"withdrawn_at"`
		URL       string `json:"html_url"`
		Summary   string `json:"summary"`
		Vulns     []struct {
			Package struct {
				Ecosystem string `json:"ecosystem"`
				Name      string `json:"name"`
			} `json:"package"`
			Range   string `json:"vulnerable_version_range"`
			Patched string `json:"patched_versions"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, 0, errors.New("github advisories: not the list's JSON") // json's message can quote the body
	}
	advisories = []GHSA{}
	for _, a := range list {
		if !ghsaID.MatchString(a.ID) {
			bad++
			continue
		}
		var c cleaner
		g := GHSA{ID: a.ID, Severity: cut(c.clean(a.Severity), 200), Summary: cut(c.clean(a.Summary), 200), Withdrawn: a.Withdrawn != ""}
		if cveID.MatchString(a.CVE) {
			g.CVE = a.CVE
		}
		if _, err := time.Parse(time.RFC3339, a.Published); err == nil {
			g.Published = a.Published
		}
		if u := c.clean(a.URL); strings.HasPrefix(u, "https://github.com/") {
			g.URL = u
		}
		for _, v := range a.Vulns {
			g.Vulns = append(g.Vulns, GHSAVuln{
				Ecosystem: cut(strings.ToLower(c.clean(v.Package.Ecosystem)), 200), Package: cut(c.clean(v.Package.Name), 200),
				Range: cut(c.clean(v.Range), 200), Patched: cut(c.clean(v.Patched), 200),
			})
		}
		g.Hidden = c.hidden
		advisories = append(advisories, g)
	}
	return advisories, bad, nil
}

// cut keeps at most n runes of s.
func cut(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}
