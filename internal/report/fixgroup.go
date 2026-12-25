package report

import "strconv"

// fixesInListNote stands in for a long list of "update to" lines on a group with a command.
const fixesInListNote = "Each advisory's fixed version is in the list below."

// fixGroup is one entry in a grouped section: one card (Members empty) or several findings that
// share the same fix.
type fixGroup struct {
	Card      card     // the whole entry when Members is empty; otherwise the shared Kind, Badge, Steps, StepsMore, Hidden, Stale, and StepsNote only when every member has the same one
	Title     string   // the members' products, distinct, in member order: joinAnd of up to 3, else "a, b, c and N more"
	Version   string   // "Installed X" when all members have one product and one version; else ""
	Summary   string   // "N advisories share this fix." (steps) or "N advisories name this installed version." (no steps); "(M findings)" when the advisories are fewer
	FixesNote string   // set instead of Fixes when a group with steps has more than three distinct lines
	Fixes     []string // each member's distinct "What to do" line, in member order; nil for a group with steps and more than three of them
	Members   []card   // the members, with Steps and StepsMore cleared, and StepsNote kept only where it differs from the group card's; nil for a group of one
	Show      string   // "Show the N advisories", or "Show the M findings" when advisories are fewer than findings
}

// groupCards folds a section's cards into groups that share the same fix (spec section 7.7, as
// amended by the group-by-fix plan). Groups come in the order of their first member, and nothing
// is dropped: every input card is either a one-card group or a member of exactly one group.
func groupCards(cs []card) []fixGroup {
	var buckets [][]card
	index := map[string]int{}
	for _, c := range cs {
		k := fixKey(c)
		i, ok := index[k]
		if !ok {
			i = len(buckets)
			index[k] = i
			buckets = append(buckets, nil)
		}
		buckets[i] = append(buckets[i], c)
	}
	out := make([]fixGroup, 0, len(buckets))
	for _, b := range buckets {
		out = append(out, buildGroup(b))
	}
	return out
}

func buildGroup(b []card) fixGroup {
	if len(b) == 1 {
		return fixGroup{Card: b[0]}
	}
	stale, hidden := true, false
	for _, c := range b {
		stale = stale && c.Stale
		hidden = hidden || c.Hidden
	}
	// The group's card is a copy of the first member whose Stale matches the group's, so its
	// badge agrees with the stale flag.
	lead := b[0]
	for _, c := range b {
		if c.Stale == stale {
			lead = c
			break
		}
	}
	g := fixGroup{Card: lead}
	g.Card.Stale, g.Card.Hidden = stale, hidden

	// The group card shows the lead's note only when every member has that same note; a member
	// whose note differs keeps its own.
	sameNote := true
	for _, c := range b {
		sameNote = sameNote && c.StepsNote == lead.StepsNote
	}
	groupNote := ""
	if sameNote {
		groupNote = lead.StepsNote
	}
	g.Card.StepsNote = groupNote

	var products, fixes []string
	seenProduct, seenFix, seenAdvisory := map[string]bool{}, map[string]bool{}, map[string]bool{}
	oneVersion := true
	for _, c := range b {
		if !seenProduct[c.Product] {
			seenProduct[c.Product] = true
			products = append(products, c.Product)
		}
		if l := fixLine(c); l != "" && !seenFix[l] {
			seenFix[l] = true
			fixes = append(fixes, l)
		}
		seenAdvisory[c.Advisory] = true
		oneVersion = oneVersion && c.Product == b[0].Product && c.Version == b[0].Version
		m := c
		m.Steps, m.StepsMore = nil, 0
		if m.StepsNote == groupNote {
			m.StepsNote = ""
		}
		g.Members = append(g.Members, m)
	}
	if len(products) <= 3 {
		g.Title = joinAnd(products)
	} else {
		g.Title = products[0] + ", " + products[1] + ", " + products[2] + " and " + strconv.Itoa(len(products)-3) + " more"
	}
	findingsN := strconv.Itoa(len(b))
	adv := len(seenAdvisory)
	count, verb, show := findingsN+" advisories", "", "Show the "+findingsN+" advisories"
	if adv != len(b) {
		count, show = strconv.Itoa(adv)+" advisories ("+findingsN+" findings)", "Show the "+findingsN+" findings"
		if adv == 1 {
			count = "1 advisory (" + findingsN + " findings)"
			verb = "s"
		}
	}
	g.Fixes = fixes
	if len(lead.Steps) > 0 {
		g.Summary = count + " share" + verb + " this fix."
		if len(fixes) > 3 {
			g.Fixes, g.FixesNote = nil, fixesInListNote
		}
	} else {
		g.Summary = count + " name" + verb + " this installed version."
	}
	if oneVersion && b[0].Version != "" {
		g.Version = "Installed " + b[0].Version
	}
	g.Show = show
	groupAside(&g, b)
	groupLead(&g)
	return g
}

// fixKey says which cards share a fix. A card with steps is keyed by its steps and count of further
// copies (not its note: one command is one card); a card without steps by its product, installed
// version and note. The two kinds carry
// different prefixes so one can never equal the other. The separators are control characters that
// oneLine text cannot contain, so keys never collide by concatenation.
func fixKey(c card) string {
	if len(c.Steps) == 0 {
		return "p" + c.Product + "\x1f" + c.Version + "\x1d" + c.StepsNote
	}
	k := "s"
	for i, s := range c.Steps {
		if i > 0 {
			k += "\x1e"
		}
		k += s.Where + "\x1f" + s.Command
	}
	return k + "\x1d" + strconv.Itoa(c.StepsMore)
}

// fixLine is the "What to do" line of a card with no steps.
func fixLine(c card) string {
	if c.FixedVersion == "" {
		return c.Fix
	}
	l := "Update to " + c.FixedVersion + " or later."
	if c.FixExtra != "" {
		l += " " + c.FixExtra
	}
	return l
}
