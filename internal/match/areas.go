// Package match turns advisories into findings: one matcher per watch area. A matcher never drops
// what it finds (spec §6.4): a version it cannot compare is "possibly affected", and an input it did
// not have makes its area "not fully checked", with a fixed cause code, never "nothing found".
package match

import (
	"slices"
	"strings"
)

// Watch areas (status.json watch_areas) and their statuses.
const (
	AreaCodeDependencies  = "code_dependencies"
	AreaAITooling         = "ai_tooling"
	AreaPrograms          = "programs"
	AreaWindows           = "windows"
	AreaBrowsers          = "browsers"
	AreaBrowserExtensions = "browser_extensions"
	AreaVSCodeExtensions  = "vscode_extensions"

	StatusChecked         = "checked"
	StatusNotFullyChecked = "not_fully_checked"
	StatusNotPresent      = "not_present"
)

// Coverage is one watch area's state after matching. Causes are fixed codes (^[a-z_]{1,40}$) for
// what failed this run; Limits counts, by fixed code, the items checked only partly by design (an
// extension whose store gives no verdict: milestone 3e, Question 63). Examined counts what was
// compared. Read holds the advisories the matcher read whole this run (an MSRC document read for
// this PC, a stored bundle record), nil for matchers the read rule does not cover (Question 52):
// never in status, and MergeCoverage ignores it.
type Coverage struct {
	Area     string          `json:"area"`
	Status   string          `json:"status"`
	Causes   []string        `json:"causes,omitempty"`
	Limits   map[string]int  `json:"limits,omitempty"`
	Examined int             `json:"examined"`
	Read     map[string]bool `json:"-"`
}

// Cause adds a cause code once and marks the area not fully checked.
func (c *Coverage) Cause(code string) {
	if !slices.Contains(c.Causes, code) {
		c.Causes = append(c.Causes, code)
	}
	c.Status = StatusNotFullyChecked
}

// Limit counts one item checked only partly by design. It never changes the status: the spec keeps
// "not fully checked" for an input that failed this run (§5.3, §8.1).
func (c *Coverage) Limit(code string) {
	if c.Limits == nil {
		c.Limits = map[string]int{}
	}
	c.Limits[code]++
}

// areaOrder is the order watch areas are reported in.
var areaOrder = []string{AreaCodeDependencies, AreaAITooling, AreaPrograms, AreaWindows, AreaBrowsers, AreaBrowserExtensions, AreaVSCodeExtensions}

// MergeCoverage folds the coverages several matchers report for one area into one, in area order
// (an unknown area after the known ones, by name): Examined summed, causes joined (sorted, each
// once), limits summed per code, and the status the weakest: not fully checked when any is, else
// checked when any is, else not present. No matcher's report overwrites another's.
func MergeCoverage(covs []Coverage) []Coverage {
	by := map[string]*Coverage{}
	var areas []string
	for _, c := range covs {
		m, ok := by[c.Area]
		if !ok {
			m = &Coverage{Area: c.Area, Status: StatusNotPresent}
			by[c.Area] = m
			areas = append(areas, c.Area)
		}
		m.Examined += c.Examined
		for _, cause := range c.Causes {
			if !slices.Contains(m.Causes, cause) {
				m.Causes = append(m.Causes, cause)
			}
		}
		for code, n := range c.Limits {
			if m.Limits == nil {
				m.Limits = map[string]int{}
			}
			m.Limits[code] += n
		}
		switch {
		case c.Status == StatusNotFullyChecked:
			m.Status = StatusNotFullyChecked
		case c.Status == StatusChecked && m.Status == StatusNotPresent:
			m.Status = StatusChecked
		}
	}
	rank := func(a string) int {
		if i := slices.Index(areaOrder, a); i >= 0 {
			return i
		}
		return len(areaOrder)
	}
	slices.SortFunc(areas, func(a, b string) int {
		if ra, rb := rank(a), rank(b); ra != rb {
			return ra - rb
		}
		return strings.Compare(a, b)
	})
	out := make([]Coverage, 0, len(areas))
	for _, a := range areas {
		slices.Sort(by[a].Causes)
		out = append(out, *by[a])
	}
	return out
}

// CauseKind says what a cause code means for "All clear" on the page.
type CauseKind int

const (
	// Unfinished: a check that should have worked did not, so the result is not complete.
	Unfinished CauseKind = iota
	// Lasting: something about this PC that no later scan changes. The page names it, and does not
	// call every scan incomplete for it.
	Lasting
	// OwnLine: the page counts it by itself.
	OwnLine
)

// causeKinds has every cause code (a test reads them from the code). A code that is missing is Unfinished.
var causeKinds = map[string]CauseKind{
	"browser_channel_not_stable":  Lasting,
	"mcp_project_unread":          Lasting,
	"project_root_missing":        Lasting,
	"version_line_unknown":        Lasting,
	"kev_records_pending":         OwnLine,
	"msrc_documents_pending":      OwnLine,
	"brave_notes_empty":           Unfinished,
	"browser_version_unreadable":  Unfinished,
	"chrome_releases_empty":       Unfinished,
	"cve_bundle_unavailable":      Unfinished,
	"edge_notes_empty":            Unfinished,
	"extension_list_missing":      Unfinished,
	"gate_undecided":              Unfinished,
	"github_repo_stale":           Unfinished,
	"kev_unavailable":             Unfinished,
	"ms_advisories_unavailable":   Unfinished,
	"ms_advisory_details_missing": Unfinished,
	"ms_advisory_product_unread":  Unfinished,
	"msrc_documents_failed":       Unfinished,
	"msrc_no_documents":           Unfinished,
	"msrc_unparsed_products":      Unfinished,
	"node_index_unavailable":      Unfinished,
	"osv_details_missing":         Unfinished,
	"osv_not_checked":             Unfinished,
	"product_feed_unavailable":    Unfinished,
	"removed_list_empty":          Unfinished,
	"translations_invalid":        Unfinished,
	"update_check_not_answered":   Unfinished,
	"windows_version_unreadable":  Unfinished,
}

// KindOf is code's kind.
func KindOf(code string) CauseKind { return causeKinds[code] }
