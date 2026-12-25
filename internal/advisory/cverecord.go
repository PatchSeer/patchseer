package advisory

import (
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Change is a status change inside a version range ("at" this version the status becomes ...).
type Change struct{ At, Status string }

// Range is one entry of a CVE JSON 5 product's versions.
type Range struct {
	Version, LessThan, LessThanOrEqual, VersionType, Status string
	Changes                                                 []Change
}

// Product is one affected product of a CVE record, from the CNA's container or an ADP's.
type Product struct {
	Container, Vendor, Name, DefaultStatus string
	Versions                               []Range
}

// CVERecord is a CVE JSON 5 record: its ID, state and affected products. Exploitation is CISA's
// ADP SSVC "Exploitation" value ("active", "poc", "none", or "" when CISA gave none; Question 33:
// "active" counts as exploited), and Published the date the record was published ("" when the
// record's timestamp is not one). Severity is the highest CVSS 3 or 4 rating any container gives, in
// capitals ("CRITICAL"), or "" when none does.
type CVERecord struct {
	ID, State               string
	Exploitation, Published string
	Severity                string `json:",omitempty"`
	Products                []Product
	Hidden                  bool
}

type cveAffected struct {
	Vendor        string `json:"vendor"`
	Product       string `json:"product"`
	DefaultStatus string `json:"defaultStatus"`
	Versions      []struct {
		Version         string `json:"version"`
		LessThan        string `json:"lessThan"`
		LessThanOrEqual string `json:"lessThanOrEqual"`
		VersionType     string `json:"versionType"`
		Status          string `json:"status"`
		Changes         []struct {
			At     string `json:"at"`
			Status string `json:"status"`
		} `json:"changes"`
	} `json:"versions"`
}

// cveMetric is one entry of a container's metrics: a CVSS rating, or CISA's SSVC under "other".
type cveMetric struct {
	V30   json.RawMessage `json:"cvssV3_0"`
	V31   json.RawMessage `json:"cvssV3_1"`
	V40   json.RawMessage `json:"cvssV4_0"`
	Other struct {
		Type    string          `json:"type"`
		Content json.RawMessage `json:"content"` // its shape depends on the type
	} `json:"other"`
}

// ParseCVERecord reads a CVE JSON 5 record (the CVE List and the CVE Services API serve the same
// form): the ID, which must be a CVE ID, the state, then the CNA container's affected products and
// every ADP container's, in that order (Question 7: an ADP container can repair an "n/a" vendor).
func ParseCVERecord(body []byte) (CVERecord, error) {
	var doc struct {
		Meta struct {
			ID        string `json:"cveId"`
			State     string `json:"state"`
			Published string `json:"datePublished"`
		} `json:"cveMetadata"`
		Containers struct {
			CNA struct {
				Affected []cveAffected   `json:"affected"`
				Metrics  json.RawMessage `json:"metrics"` // only its ratings are read: an odd shape refuses nothing
			} `json:"cna"`
			ADP []struct {
				Provider struct {
					ShortName string `json:"shortName"`
				} `json:"providerMetadata"`
				Metrics  []cveMetric   `json:"metrics"`
				Affected []cveAffected `json:"affected"`
			} `json:"adp"`
		} `json:"containers"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return CVERecord{}, errors.New("cve record: not CVE JSON 5") // json's message can quote the body
	}
	if !cveID.MatchString(doc.Meta.ID) {
		return CVERecord{}, errors.New("cve record: no valid CVE ID")
	}
	var c cleaner
	r := CVERecord{ID: doc.Meta.ID, State: c.clean(doc.Meta.State)}
	add := func(container string, affected []cveAffected) {
		for _, a := range affected {
			p := Product{Container: container, Vendor: c.clean(a.Vendor), Name: c.clean(a.Product), DefaultStatus: c.clean(a.DefaultStatus)}
			for _, v := range a.Versions {
				rg := Range{Version: c.clean(v.Version), LessThan: c.clean(v.LessThan), LessThanOrEqual: c.clean(v.LessThanOrEqual),
					VersionType: c.clean(v.VersionType), Status: c.clean(v.Status)}
				for _, ch := range v.Changes {
					rg.Changes = append(rg.Changes, Change{At: c.clean(ch.At), Status: c.clean(ch.Status)})
				}
				p.Versions = append(p.Versions, rg)
			}
			r.Products = append(r.Products, p)
		}
	}
	add("cna", doc.Containers.CNA.Affected)
	var rated []cveMetric
	_ = json.Unmarshal(doc.Containers.CNA.Metrics, &rated) // what could be read stays
	r.Severity = highest("", rated)
	for _, adp := range doc.Containers.ADP {
		add("adp", adp.Affected)
		r.Severity = highest(r.Severity, adp.Metrics)
		if !strings.EqualFold(adp.Provider.ShortName, "CISA-ADP") {
			continue
		}
		for _, m := range adp.Metrics {
			if m.Other.Type != "ssvc" {
				continue
			}
			if e := ssvcExploitation(m.Other.Content); exploitationRank[e] > exploitationRank[r.Exploitation] {
				r.Exploitation = e
			}
		}
	}
	if _, err := time.Parse(time.RFC3339, doc.Meta.Published); err == nil {
		r.Published = doc.Meta.Published[:10]
	}
	r.Hidden = c.hidden
	return r, nil
}

// severityRank orders CVSS's ratings; when a record has more than one, the highest is kept.
var severityRank = map[string]int{"NONE": 1, "LOW": 2, "MEDIUM": 3, "HIGH": 4, "CRITICAL": 5}

// highest is the highest of best and the known ratings in ms.
func highest(best string, ms []cveMetric) string {
	for _, m := range ms {
		for _, raw := range []json.RawMessage{m.V30, m.V31, m.V40} {
			var c struct {
				BaseSeverity string `json:"baseSeverity"`
			}
			if json.Unmarshal(raw, &c) != nil {
				continue
			}
			if s := strings.ToUpper(c.BaseSeverity); severityRank[s] > severityRank[best] {
				best = s
			}
		}
	}
	return best
}

// exploitationRank orders SSVC's Exploitation values; when CISA gives more than one, the strongest
// is kept.
var exploitationRank = map[string]int{"none": 1, "poc": 2, "active": 3}

// ssvcExploitation reads the Exploitation option of an SSVC metric's content; anything but the
// three known values (or a content of another shape) is "".
func ssvcExploitation(content json.RawMessage) string {
	var c struct {
		Options []map[string]json.RawMessage `json:"options"`
	}
	if json.Unmarshal(content, &c) != nil {
		return ""
	}
	best := ""
	for _, o := range c.Options {
		var v string
		if json.Unmarshal(o["Exploitation"], &v) != nil {
			continue
		}
		if v = strings.ToLower(v); exploitationRank[v] > exploitationRank[best] {
			best = v
		}
	}
	return best
}
