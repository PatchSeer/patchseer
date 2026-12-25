package advisory

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// WindowsFix is one Windows product an MSRC document fixes, and the build that fixes it. Family
// has the values of the inventory's Windows item (windows10, windows11, server); Arch is x64,
// arm64, x86, or "" for a server (its name names none). Line (10.0, 6.3, ...) is for display only:
// build numbers do not repeat across lines.
type WindowsFix struct {
	Family, Arch, Line string
	Build, Revision    int
	KB                 string
}

// MSRCDoc is what one MSRC CSAF document says about Windows. Unparsed counts the affected editions of
// Windows that were not understood or have no fixed build: they make the Windows area "not fully
// checked", never silently dropped. Apps counts the affected products whose name starts with
// "Windows" but that are not an edition (Defender, the Security App, Sysinternals tools: apps with
// their own versions, found 2026-10-28), counted apart and never compared with the build.
type MSRCDoc struct {
	CVE, Version string
	Exploited    bool
	Windows      []WindowsFix
	NoFix        []WindowsEdition // affected, and the document lists no fix for them
	Unparsed     int
	Apps         int
}

var (
	// The version is optional: MSRC names the original Windows 10 release (build 10240) "Windows 10
	// for x64-based Systems". 32-bit products are "for 32-bit Systems", without "-based" (a pattern
	// written from an x64 example drops them). Case varies ("version 26H1").
	msrcClient = regexp.MustCompile(`(?i)^Windows (10|11)( Version \S+)? for (x64-based|ARM64-based|32-bit) Systems\b`)
	// Also "Windows Server 2008 for 32-bit Systems Service Pack 2" and "Windows Server 2022, 23H2
	// Edition": the build in the fix tells them apart.
	msrcServer = regexp.MustCompile(`(?i)^Windows Server (\d{4})( R2)?\b`)
	msrcBuild  = regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)\.(\d+)$`)
	// An edition of Windows: "Windows" followed by a version number, "Server" or "RT". Any other
	// "Windows ..." name is an app with its own version (Defender, the Security App).
	msrcEdition = regexp.MustCompile(`(?i)^Windows (\d|Server\b|RT\b)`)
)

type csafBranch struct {
	Product *struct {
		ID   string `json:"product_id"`
		Name string `json:"name"`
	} `json:"product"`
	Branches []csafBranch `json:"branches"`
}

// ParseMSRC reads an MSRC CSAF document: every product in the product tree (by its ID), and every
// vulnerability's affected products, vendor fixes (the build before the first ":" of details, and
// the KB page) and exploit status ("Exploited:Yes" anywhere makes the document exploited).
// ErrNoCVE: a CSAF document that names no CVE (an ADV-style advisory): nothing to match, stored as
// such, never a failed fetch (3b minor m7).
var ErrNoCVE = errors.New("msrc: the document names no CVE")

func ParseMSRC(body []byte) (MSRCDoc, error) {
	var doc struct {
		Document struct {
			Tracking struct {
				Version string `json:"version"`
			} `json:"tracking"`
		} `json:"document"`
		ProductTree struct {
			Branches []csafBranch `json:"branches"`
			Full     []struct {
				ID   string `json:"product_id"`
				Name string `json:"name"`
			} `json:"full_product_names"`
		} `json:"product_tree"`
		Vulnerabilities []struct {
			CVE    string `json:"cve"`
			Status struct {
				KnownAffected []string `json:"known_affected"`
			} `json:"product_status"`
			Remediations []struct {
				Category   string   `json:"category"`
				ProductIDs []string `json:"product_ids"`
				Details    string   `json:"details"`
				URL        string   `json:"url"`
			} `json:"remediations"`
			Threats []struct {
				Category string `json:"category"`
				Details  string `json:"details"`
			} `json:"threats"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return MSRCDoc{}, errors.New("msrc: not a CSAF document") // json's message can quote the body
	}
	if len(doc.Vulnerabilities) == 0 {
		return MSRCDoc{}, fmt.Errorf("%w (no vulnerability)", ErrNoCVE)
	}
	if !cveID.MatchString(doc.Vulnerabilities[0].CVE) {
		return MSRCDoc{}, fmt.Errorf("%w (no valid CVE ID)", ErrNoCVE)
	}
	// Every product in the tree, by ID (version-range leaves hold the names known_affected uses).
	names := map[string]string{}
	var walk func([]csafBranch)
	walk = func(bs []csafBranch) {
		for _, b := range bs {
			if b.Product != nil && b.Product.ID != "" {
				names[b.Product.ID] = b.Product.Name
			}
			walk(b.Branches)
		}
	}
	walk(doc.ProductTree.Branches)
	for _, p := range doc.ProductTree.Full {
		names[p.ID] = p.Name
	}
	var c cleaner
	d := MSRCDoc{CVE: doc.Vulnerabilities[0].CVE, Version: c.clean(doc.Document.Tracking.Version)}
	seen := map[WindowsFix]bool{}
	for _, v := range doc.Vulnerabilities {
		for _, th := range v.Threats {
			if th.Category == "exploit_status" && strings.Contains(strings.ToLower(strings.ReplaceAll(th.Details, " ", "")), "exploited:yes") {
				d.Exploited = true
			}
		}
		type fix struct{ build, kb string }
		fixes := map[string]fix{}
		for _, r := range v.Remediations {
			if r.Category != "vendor_fix" {
				continue
			}
			build, _, _ := strings.Cut(r.Details, ":")
			for _, id := range r.ProductIDs {
				if _, ok := fixes[id]; !ok {
					fixes[id] = fix{build: strings.TrimSpace(build), kb: kbLink(r.URL)}
				}
			}
		}
		for _, id := range v.Status.KnownAffected {
			name := strings.TrimSpace(names[id])
			if !strings.HasPrefix(strings.ToLower(name), "windows") {
				continue // another Microsoft product
			}
			if !msrcEdition.MatchString(name) {
				d.Apps++ // a Windows-named app, not an edition: counted, never a gap
				continue
			}
			e, kind := WindowsProduct(name)
			if kind != KnownWindows {
				d.Unparsed++
				continue
			}
			f, ok := fixes[id]
			if !ok {
				if !slices.Contains(d.NoFix, e) {
					d.NoFix = append(d.NoFix, e)
				}
				continue
			}
			m := msrcBuild.FindStringSubmatch(f.build)
			if m == nil {
				d.Unparsed++
				continue
			}
			build, err1 := strconv.Atoi(m[3])
			rev, err2 := strconv.Atoi(m[4])
			if err1 != nil || err2 != nil {
				d.Unparsed++
				continue
			}
			w := WindowsFix{Family: e.Family, Arch: e.Arch, Line: m[1] + "." + m[2], Build: build, Revision: rev}
			if seen[w] {
				continue
			}
			seen[w] = true
			w.KB = c.clean(f.kb)
			d.Windows = append(d.Windows, w)
		}
	}
	sort.Slice(d.Windows, func(i, j int) bool {
		a, b := d.Windows[i], d.Windows[j]
		switch {
		case a.Family != b.Family:
			return a.Family < b.Family
		case a.Arch != b.Arch:
			return a.Arch < b.Arch
		case a.Line != b.Line:
			return a.Line < b.Line
		case a.Build != b.Build:
			return a.Build < b.Build
		}
		return a.Revision < b.Revision
	})
	return d, nil
}

// kbLink keeps a remediation URL only when it is an https address with a host.
func kbLink(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return ""
	}
	return u.String()
}
