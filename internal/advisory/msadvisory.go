package advisory

import (
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Microsoft's Update Guide API (spec §5.2, amended 2026-12-24): the advisories Microsoft numbers
// ADV..., which can warn about a flaw before there is a fix. The API serves Microsoft's own pages and
// nothing promises its shape, so anything unexpected is an error, never an empty list.

// WindowsEdition is a Windows an advisory names. Family has the values of the inventory's Windows
// item. Release is "26H2", a server's year ("2022", "2012 R2"), or ""
// when the name has none (the original Windows 10, a server's "23H2 Edition").
type WindowsEdition struct{ Family, Release, Arch string }

// ProductKind is what a product name in a Microsoft list is.
type ProductKind int

const (
	NotWindows    ProductKind = iota // another product, or an app whose name starts with "Windows"
	OlderWindows                     // an edition before Windows 10: never this program's PC
	KnownWindows                     // Windows 10, 11 or a server, understood
	UnreadWindows                    // an edition of Windows whose name was not understood
)

var (
	olderWindows = regexp.MustCompile(`(?i)^Windows (7|8|8\.1|RT|RT 8\.1|Vista|XP)( |$)`)
	msAdvisoryID = regexp.MustCompile(`^ADV\d{6,8}$`)
)

// WindowsProduct reads a product name from a Microsoft list.
func WindowsProduct(name string) (WindowsEdition, ProductKind) {
	name = strings.TrimPrefix(strings.TrimSpace(name), "Microsoft ")
	if m := msrcClient.FindStringSubmatch(name); m != nil {
		_, release, _ := strings.Cut(strings.TrimSpace(m[2]), " ")
		return WindowsEdition{Family: "windows" + m[1], Release: strings.ToUpper(release), Arch: msrcArch(m[3])}, KnownWindows
	}
	if m := msrcServer.FindStringSubmatch(name); m != nil {
		release := m[1] + strings.ToUpper(m[2])
		if strings.HasPrefix(name[len(m[0]):], ",") { // "Windows Server 2022, 23H2 Edition" is not Server 2022
			release = ""
		}
		return WindowsEdition{Family: "server", Release: release}, KnownWindows
	}
	switch {
	case !msrcEdition.MatchString(name):
		return WindowsEdition{}, NotWindows
	case olderWindows.MatchString(name):
		return WindowsEdition{}, OlderWindows
	}
	return WindowsEdition{}, UnreadWindows
}

// msrcArch is the processor type a client product name ends with.
func msrcArch(s string) string {
	switch strings.ToLower(s) {
	case "x64-based":
		return "x64"
	case "arm64-based":
		return "arm64"
	}
	return "x86"
}

// WindowsBuild is a build and its update revision: 26100 and 4652 of 10.0.26100.4652.
type WindowsBuild struct{ Build, Revision int }

// MSProduct is one Windows edition an ADV advisory names as affected. No Builds and no OtherFix: the
// advisory lists no fix for it.
type MSProduct struct {
	Advisory string
	Edition  WindowsEdition
	Unread   bool   // an edition of Windows whose name was not understood: Edition is empty
	Impact   string // "Spoofing"; also "Not a Vulnerability" and "Defense in Depth", which are notices
	Builds   []WindowsBuild
	OtherFix bool // a fix is listed whose build could not be read
}

// MSAdvisory is an ADV advisory's own facts. CVEs are those its title names: the text also names
// other flaws.
type MSAdvisory struct {
	ID, Title string
	CVEs      []string
	Exploited bool
	Revised   time.Time // zero when it gave no usable date
}

// msRows reads the API's list. A second page or a count that does not match means rows are missing.
func msRows[T any](body []byte) ([]T, error) {
	var doc struct {
		Next  json.RawMessage `json:"@odata.nextLink"`
		Count *int            `json:"@odata.count"`
		Value []T             `json:"value"`
	}
	switch err := json.Unmarshal(body, &doc); {
	case err != nil:
		return nil, errors.New("msrc advisories: not the expected JSON") // json's message can quote the body
	case doc.Next != nil:
		return nil, errors.New("msrc advisories: the list has a second page")
	case len(doc.Value) == 0:
		return nil, errors.New("msrc advisories: an empty list")
	case doc.Count != nil && *doc.Count != len(doc.Value):
		return nil, errors.New("msrc advisories: the list is not as long as it says")
	}
	return doc.Value, nil
}

var errMSRow = errors.New("msrc advisories: a row without a field it always had")

// ParseMSProducts reads the affected products and keeps the Windows ones; named has every advisory that
// names a product, Windows or not. At least one must be a
// Windows 10 or 11 it understands: Microsoft renaming them all is a changed list, not a safe PC.
func ParseMSProducts(body []byte) (products []MSProduct, named map[string]bool, err error) {
	type row struct {
		ID      string           `json:"cveNumber"`
		Product string           `json:"product"`
		Impact  json.RawMessage  `json:"impact"` // null for an advisory without one; the field is always there
		Fixes   *json.RawMessage `json:"kbArticles"`
	}
	rows, err := msRows[row](body)
	if err != nil {
		return nil, nil, err
	}
	named = map[string]bool{}
	clients := 0
	for _, r := range rows {
		var impact *string // reading it below also fails when the field is not there
		var fixes []struct {
			Build string `json:"fixedBuildNumber"`
		}
		if !msAdvisoryID.MatchString(r.ID) || r.Product == "" || r.Fixes == nil ||
			json.Unmarshal(r.Impact, &impact) != nil || json.Unmarshal(*r.Fixes, &fixes) != nil || fixes == nil {
			return nil, nil, errMSRow
		}
		named[r.ID] = true
		e, kind := WindowsProduct(r.Product)
		if kind != KnownWindows && kind != UnreadWindows {
			continue
		}
		if e.Family == "windows10" || e.Family == "windows11" {
			clients++
		}
		p := MSProduct{Advisory: r.ID, Edition: e, Unread: kind == UnreadWindows}
		if impact != nil {
			var c cleaner
			p.Impact = strings.TrimSpace(c.clean(*impact))
		}
		for _, f := range fixes {
			if b, ok := windowsBuild(f.Build); ok {
				p.Builds = append(p.Builds, b)
			} else {
				p.OtherFix = true
			}
		}
		products = append(products, p)
	}
	if clients == 0 {
		return nil, nil, errors.New("msrc advisories: no Windows 10 or 11 product could be read")
	}
	return products, named, nil
}

// windowsBuild reads 10.0.26100.4652.
func windowsBuild(s string) (WindowsBuild, bool) {
	m := msrcBuild.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return WindowsBuild{}, false
	}
	b, err1 := strconv.Atoi(m[3])
	r, err2 := strconv.Atoi(m[4])
	return WindowsBuild{b, r}, err1 == nil && err2 == nil
}

// ParseMSAdvisories reads the advisories by ID. The exploited field is left out for some of them; a
// list where none has it, or a value it never had, is a changed list: a flaw must not look calmer
// than Microsoft says it is.
func ParseMSAdvisories(body []byte) (map[string]MSAdvisory, error) {
	type row struct {
		ID        string  `json:"cveNumber"`
		Title     string  `json:"cveTitle"`
		Exploited *string `json:"exploited"`
		Revised   string  `json:"latestRevisionDate"`
	}
	rows, err := msRows[row](body)
	if err != nil {
		return nil, err
	}
	out := map[string]MSAdvisory{}
	known := false
	for _, r := range rows {
		var c cleaner
		a := MSAdvisory{ID: r.ID, Title: strings.TrimSpace(c.clean(r.Title))}
		if !msAdvisoryID.MatchString(r.ID) || a.Title == "" {
			return nil, errMSRow
		}
		if r.Exploited != nil {
			known = true
			switch strings.ToLower(strings.TrimSpace(*r.Exploited)) {
			case "yes":
				a.Exploited = true
			case "no", "", "n/a":
			default:
				return nil, errors.New("msrc advisories: an exploited value not known")
			}
		}
		for _, id := range cveInText.FindAllString(a.Title, -1) {
			if len(a.CVEs) == 0 || a.CVEs[len(a.CVEs)-1] != id {
				a.CVEs = append(a.CVEs, id)
			}
		}
		if t, err := time.Parse(time.RFC3339, r.Revised); err == nil {
			a.Revised = t.UTC()
		}
		out[a.ID] = a
	}
	if !known {
		return nil, errors.New("msrc advisories: no advisory says whether it is exploited")
	}
	return out, nil
}
