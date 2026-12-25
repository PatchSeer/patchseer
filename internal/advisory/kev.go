// Package advisory turns fetched bodies into typed advisories: pure functions, bytes in, no
// network. Every kept string passes textsafe.Clean, and Hidden says when that removed anything.
package advisory

import (
	"encoding/json"
	"errors"
	"regexp"

	"github.com/patchseer/patchseer/internal/textsafe"
)

// cveID is a CVE identifier; six-digit numbers are real (m2 probe finding 11).
var cveID = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// KEVEntry is one entry of CISA's Known Exploited Vulnerabilities catalog.
type KEVEntry struct {
	CVE, Vendor, Product, Name, DateAdded, DueDate, RequiredAction string
	Ransomware, Hidden                                             bool
}

// ParseKEV reads the KEV catalog's vulnerabilities, in the catalog's order. An entry whose ID is
// not a CVE ID is counted in bad and never kept.
func ParseKEV(body []byte) (entries []KEVEntry, bad int, err error) {
	var doc struct {
		Vulnerabilities []struct {
			CVE            string `json:"cveID"`
			Vendor         string `json:"vendorProject"`
			Product        string `json:"product"`
			Name           string `json:"vulnerabilityName"`
			DateAdded      string `json:"dateAdded"`
			DueDate        string `json:"dueDate"`
			RequiredAction string `json:"requiredAction"`
			Ransomware     string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, 0, errors.New("kev: not the catalog's JSON") // json's message can quote the body
	}
	for _, v := range doc.Vulnerabilities {
		if !cveID.MatchString(v.CVE) {
			bad++
			continue
		}
		var c cleaner
		entries = append(entries, KEVEntry{
			CVE: v.CVE, Vendor: c.clean(v.Vendor), Product: c.clean(v.Product), Name: c.clean(v.Name),
			DateAdded: c.clean(v.DateAdded), DueDate: c.clean(v.DueDate), RequiredAction: c.clean(v.RequiredAction),
			Ransomware: v.Ransomware == "Known", Hidden: c.hidden,
		})
	}
	return entries, bad, nil
}

// cleaner passes each string through textsafe.Clean and remembers whether anything was removed.
type cleaner struct{ hidden bool }

func (c *cleaner) clean(s string) string {
	out, removed := textsafe.Clean(s)
	c.hidden = c.hidden || removed
	return out
}
