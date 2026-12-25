package match

import (
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/patchseer/patchseer/internal/advisory"
	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/records"
)

// The two sources Microsoft's advisories come from (internal/sources).
const (
	MSAdvisoriesSource = "msrc-advisories"
	MSProductsSource   = "msrc-advisory-products"
)

// notices are the impacts that say an advisory is not about a flaw to fix.
var notices = map[string]bool{"none": true, "not a vulnerability": true, "defense in depth": true}

// windowsPC is this PC's Windows. ok is false when its version could not be read: no build then
// compares. A field of edition is "" when the PC does not say it.
type windowsPC struct {
	version    string
	build, rev int
	ok         bool
	released   bool // the release is known even when it is "" (the original Windows 10)
	edition    advisory.WindowsEdition
}

func pcOf(w inventory.Item) windowsPC {
	known := func(s string) string {
		if s == "unknown" {
			return ""
		}
		return s
	}
	p := windowsPC{version: w.Version, edition: advisory.WindowsEdition{Family: known(w.Extra["family"]), Arch: known(w.Extra["arch"])}}
	if p.edition.Family == "server" { // Microsoft names a server by its year
		e, _ := advisory.WindowsProduct(w.Extra["product_name"])
		p.edition.Release = e.Release
	} else {
		p.edition.Release = strings.ToUpper(strings.TrimSpace(w.Extra["display_version"]))
	}
	if m := windowsVersion.FindStringSubmatch(w.Version); m != nil {
		var err1, err2 error
		p.build, err1 = strconv.Atoi(m[1])
		p.rev, err2 = strconv.Atoi(m[2])
		p.ok = err1 == nil && err2 == nil
	}
	return p
}

// name is what a card calls this PC's Windows.
func (p windowsPC) name() string {
	n := map[string]string{"windows10": "Windows 10", "windows11": "Windows 11", "server": "Windows Server"}[p.edition.Family]
	if n == "" {
		return "Windows"
	}
	return strings.TrimSpace(n + " " + p.edition.Release)
}

// answer says whether a Windows edition is this PC's.
type answer int

const (
	no    answer = iota
	older        // only older releases than this PC's are named
	maybe        // nothing differs, and the PC does not say all of it
	yes
)

// fits says whether e's family and processor could be this PC's.
func (p windowsPC) fits(e advisory.WindowsEdition) bool {
	me := p.edition
	return (me.Family == "" || me.Family == e.Family) && (me.Arch == "" || e.Arch == "" || me.Arch == e.Arch)
}

// is says whether e names this PC's Windows: yes, no, or maybe.
func (p windowsPC) is(e advisory.WindowsEdition) answer {
	me, released := p.edition, p.edition.Release != "" || p.released
	switch {
	case !p.fits(e):
		return no
	case released && me.Release != e.Release && (me.Family != "" || e.Family != "server"):
		return no // a PC of unknown family has a client's release name, which no server's year equals
	case me.Family == "" || !released || me.Arch == "" && e.Arch != "":
		return maybe
	}
	return yes
}

// release compares e's release with this PC's, for a Windows 10 or 11 of the same family and a processor
// that fits: below 0 for an older one, above 0 for a newer one, 0 for the same or when it cannot be told.
// Release names sort as text: 1809, 2004, 20H2, 21H2, 26H1.
func (p windowsPC) release(e advisory.WindowsEdition) int {
	if p.edition.Release == "" || p.edition.Family == "" || p.edition.Family == "server" || !p.fits(e) {
		return 0
	}
	return strings.Compare(e.Release, p.edition.Release)
}

// names is the surest answer among editions. Older means every edition that fits is an older release: what
// was written before this PC's release existed does not show that it is safe.
func (p windowsPC) names(editions []advisory.WindowsEdition) answer {
	best, newer := no, false
	for _, e := range editions {
		a, c := p.is(e), p.release(e)
		if a == no && c < 0 {
			a = older
		}
		best, newer = max(best, a), newer || c > 0
	}
	if best == older && newer {
		return no
	}
	return best
}

// noFixIn is whether the document names this PC's Windows as affected with no fix. A fix for a later
// build shows that the document knew newer releases than those it names.
func (p windowsPC) noFixIn(d advisory.MSRCDoc) answer {
	a := p.names(d.NoFix)
	if a == older && slices.ContainsFunc(d.Windows, func(f advisory.WindowsFix) bool { return f.Family == p.edition.Family && f.Build > p.build }) {
		return no
	}
	return a
}

// withRelease fills in the release of a PC that does not say it (older Windows 10 has no DisplayVersion),
// when the lists' fixes show whose build this PC's is.
func (p windowsPC) withRelease(products []advisory.MSProduct) windowsPC {
	if p.edition.Release != "" || p.edition.Family == "" || !p.ok {
		return p
	}
	found := map[string]bool{}
	for _, r := range products {
		if !r.Unread && p.fits(r.Edition) && slices.ContainsFunc(r.Builds, func(b advisory.WindowsBuild) bool { return b.Build == p.build }) {
			found[r.Edition.Release] = true
		}
	}
	if len(found) == 1 {
		for release := range found {
			p.edition.Release, p.released = release, true
		}
	}
	return p
}

// fixesFor is the document's fixes for this PC's build, family and processor, as far as those are known.
func (p windowsPC) fixesFor(d advisory.MSRCDoc) []advisory.WindowsFix {
	var out []advisory.WindowsFix
	for _, f := range d.Windows {
		if p.ok && f.Build == p.build && (p.edition.Family == "" || f.Family == p.edition.Family) &&
			(p.edition.Arch == "" || f.Arch == "" || f.Arch == p.edition.Arch) {
			out = append(out, f)
		}
	}
	return out
}

const checkWindowsUpdate = "Check Windows Update: Microsoft lists a fix, and PatchSeer could not tell whether this Windows has it"

// noPatch turns f into the card for a flaw in this PC's Windows, or in what may be this PC's Windows, that
// has no fix. Its place is the
// Windows release, not the build: a monthly update brings another build and the same flaw, and must
// not bring back a card that was set aside.
func (p windowsPC) noPatch(f findings.Finding, named answer, exploited bool, revised time.Time) findings.Finding {
	f.NoPatch = true
	switch named {
	case yes:
		f.Do = "Microsoft's advisory lists no fix yet. See the advisory for ways to lower the risk until then."
	case older:
		f.Do = "Microsoft's advisory lists no fix yet, and names only older releases of Windows than yours: see the advisory."
	default:
		f.Do = "Microsoft's advisory lists no fix yet, and PatchSeer could not tell whether your Windows is affected: see the advisory."
	}
	if !revised.IsZero() {
		f.Do += " The advisory last changed " + revised.Format(time.DateOnly) + "."
	}
	return p.tiered(f, named, exploited)
}

// tiered sets f's tier and reason, and its place.
func (p windowsPC) tiered(f findings.Finding, named answer, exploited bool) findings.Finding {
	switch {
	case named == yes && exploited:
		f.Tier, f.Reason = findings.Urgent, findings.ReasonExploitedAffected
	case named == yes:
		f.Tier, f.Reason = findings.AffectsYou, findings.ReasonAffected
	case exploited:
		f.Tier, f.Reason = findings.Urgent, findings.ReasonExploitedUnknown
	default:
		f.Tier, f.Reason = findings.Possibly, findings.ReasonNotComparable
	}
	f.Places = findings.Places{}
	f.Places.Add(p.name(), f.Fixed)
	return f
}

// WithExploited is docs with every document marked exploited whose CVE an exploited advisory names: the
// document makes the card, and a flaw must not look calmer than Microsoft's other list says. docs itself
// is not changed.
func WithExploited(docs map[string]records.MSRCEntry, details map[string]advisory.MSAdvisory) map[string]records.MSRCEntry {
	told := map[string]bool{}
	for _, d := range details {
		for _, cve := range d.CVEs {
			told[cve] = told[cve] || d.Exploited
		}
	}
	out := maps.Clone(docs)
	for path, e := range out {
		if told[e.Doc.CVE] {
			e.Doc.Exploited = true
			out[path] = e
		}
	}
	return out
}

// MSAdvisories matches this PC's Windows against the advisories Microsoft numbers ADV..., which can
// name a flaw before there is a fix (spec §6.1, amended 2026-12-24). A notice about hardening gives
// nothing. Once Microsoft's document for every CVE an advisory's title names speaks for this PC,
// Windows reports the flaw, and the advisory adds no second card.
func MSAdvisories(items []inventory.Item, products []advisory.MSProduct, details map[string]advisory.MSAdvisory,
	docs map[string]records.MSRCEntry, kev map[string]bool) ([]findings.Finding, Coverage) {
	cov := Coverage{Area: AreaWindows, Status: StatusNotPresent}
	i := slices.IndexFunc(items, func(it inventory.Item) bool { return it.Kind == inventory.KindWindows })
	if i < 0 {
		return nil, cov
	}
	cov.Status = StatusChecked
	said := pcOf(items[i]) // what Windows compares by
	pc := said.withRelease(products)
	byCVE := map[string]advisory.MSRCDoc{}
	for _, e := range docs {
		byCVE[e.Doc.CVE] = e.Doc
	}
	rows := map[string][]advisory.MSProduct{}
	var ids []string
	for _, p := range products {
		if rows[p.Advisory] == nil {
			ids = append(ids, p.Advisory)
		}
		rows[p.Advisory] = append(rows[p.Advisory], p)
	}
	slices.Sort(ids)
	var out []findings.Finding
	for _, id := range ids {
		cov.Examined++
		d, haveDetails := details[id]
		f := findings.Finding{Advisory: id, Aliases: d.CVEs, Item: "windows", Reader: "windows", Product: pc.name(), Installed: pc.version,
			What: d.Title, Inputs: []string{MSAdvisoriesSource, MSProductsSource}, Links: []string{"https://msrc.microsoft.com/update-guide/vulnerability/" + id}}
		if f.What == "" {
			f.What = "Windows security advisory " + id
		}
		exploited, listed, covered := d.Exploited, false, len(d.CVEs) > 0
		for _, cve := range d.CVEs {
			doc := byCVE[cve]
			covered = covered && (len(said.fixesFor(doc)) > 0 || said.noFixIn(doc) >= maybe)
			exploited, listed = exploited || doc.Exploited, listed || kev[cve]
		}
		if listed && !exploited {
			exploited = true
			f.Inputs = append(f.Inputs, "kev")
		}
		// The rows that name this PC, or could.
		named, unread, noImpact := no, false, false
		knew := false // it names this PC's release as no flaw, or a newer one: it left this PC out on purpose
		var fit []advisory.MSProduct
		for _, p := range rows[id] {
			notice := notices[strings.ToLower(p.Impact)]
			if p.Unread {
				unread = unread || !notice
				continue
			}
			a := pc.is(p.Edition)
			if notice && a != no || pc.release(p.Edition) > 0 {
				knew = true
			}
			if a == no && pc.release(p.Edition) < 0 && len(p.Builds) == 0 && !p.OtherFix {
				a = older // a newer release of Windows holds an older one's fixes: only a flaw without one counts
			}
			if notice || a == no {
				continue
			}
			if p.Impact == "" && !exploited {
				noImpact = true
				continue
			}
			named = max(named, a)
			fit = append(fit, p)
		}
		if named == older && knew {
			named = no
		}
		var mine []advisory.MSProduct
		for _, p := range fit {
			if named == older || pc.is(p.Edition) != no {
				mine = append(mine, p)
			}
		}
		if unread && named < maybe { // the name not understood may be this PC's
			cov.Cause("ms_advisory_product_unread")
		}
		if named == no {
			if noImpact {
				cov.Limit("ms_advisory_without_impact")
			}
			continue
		}
		if !haveDetails {
			cov.Cause("ms_advisory_details_missing") // whether it is exploited is not known
		}
		if covered {
			continue
		}
		var fixes []advisory.WindowsBuild // for this PC's build
		without, unsure := false, false   // a row with no fix at all; a fix that cannot be compared
		for _, p := range mine {
			n := len(fixes)
			for _, b := range p.Builds {
				if pc.ok && b.Build == pc.build {
					fixes = append(fixes, b)
				}
			}
			switch {
			case len(p.Builds) == 0 && !p.OtherFix:
				without = true
			case len(fixes) == n:
				unsure = true
			}
		}
		below, reached := 0, 0
		for _, b := range fixes {
			if pc.rev < b.Revision {
				below++
			} else {
				reached++
			}
		}
		switch {
		case without && !unsure && below == 0: // beside a fix it has, there may be a flaw without one
			out = append(out, pc.noPatch(f, named, exploited, d.Revised))
		case reached > 0 && below == 0 && !(named == maybe && unsure):
			continue // it has the fix
		case named == yes && below > 0 && reached == 0:
			low := slices.MinFunc(fixes, func(a, b advisory.WindowsBuild) int { return a.Revision - b.Revision })
			f.Fixed = strconv.Itoa(low.Build) + "." + strconv.Itoa(low.Revision)
			f.Do = "Install the Windows update that brings build " + f.Fixed + " (Settings, Windows Update)"
			out = append(out, pc.tiered(f, yes, exploited))
		default:
			f.Do = checkWindowsUpdate
			out = append(out, pc.tiered(f, maybe, exploited))
		}
	}
	return out, cov
}
