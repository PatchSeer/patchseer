package advisory

import (
	"bytes"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"
)

// NodeIndexMinEntries is the Node.js security index's floor (the source's min_items; it held 194
// entries on 2026-10-15): fewer is a shape change, never "nothing vulnerable".
const NodeIndexMinEntries = 150

// NodeVuln is one entry of the Node.js security working group's index of core vulnerabilities:
// its CVEs (sometimes none) and Node's own range words for the vulnerable and patched versions.
type NodeVuln struct {
	Key                                string
	CVEs                               []string
	Vulnerable, Patched, Severity, Ref string
	Hidden                             bool
}

// ParseNodeIndex reads the index, sorted by key as a number. A key that is not a decimal number,
// an entry that is not an object, and a CVE value that is not a CVE ID are counted in bad (the
// entry of a bad CVE stays). The body must be an object of at least NodeIndexMinEntries entries.
func ParseNodeIndex(body []byte) (vulns []NodeVuln, bad int, err error) {
	if t := bytes.TrimSpace(body); len(t) == 0 || t[0] != '{' {
		return nil, 0, errors.New("node index: not an object")
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, 0, errors.New("node index: not the index's JSON") // json's message can quote the body
	}
	type keyed struct {
		n uint64
		k string
	}
	var keys []keyed
	for k := range raw {
		n, err := strconv.ParseUint(k, 10, 64)
		if err != nil {
			bad++
			continue
		}
		keys = append(keys, keyed{n, k})
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].n < keys[j].n })
	for _, k := range keys {
		var e struct {
			CVE        []string `json:"cve"`
			Vulnerable string   `json:"vulnerable"`
			Patched    string   `json:"patched"`
			Severity   string   `json:"severity"`
			Ref        string   `json:"ref"`
		}
		if err := json.Unmarshal(raw[k.k], &e); err != nil {
			bad++
			continue
		}
		var c cleaner
		v := NodeVuln{Key: k.k, Vulnerable: cut(c.clean(e.Vulnerable), 200), Patched: cut(c.clean(e.Patched), 200), Severity: cut(c.clean(e.Severity), 200)}
		for _, id := range e.CVE {
			if !cveID.MatchString(id) {
				bad++
				continue
			}
			v.CVEs = append(v.CVEs, id)
		}
		if r := c.clean(e.Ref); strings.HasPrefix(r, "https://") {
			v.Ref = r
		}
		v.Hidden = c.hidden
		vulns = append(vulns, v)
	}
	if len(vulns) < NodeIndexMinEntries {
		return nil, bad, errors.New("node index: too few entries")
	}
	return vulns, bad, nil
}
