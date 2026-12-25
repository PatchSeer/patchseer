package report

import (
	"reflect"
	"strconv"
	"testing"
)

func cmdCard(product, ver, adv, where, cmd string) card {
	return card{
		Kind: "package", Badge: "Fix now", Product: product, Version: ver, Advisory: adv,
		Steps: []fixStep{{Where: where, Command: cmd}},
	}
}

func bareCard(product, ver, adv, fixed string) card {
	return card{Kind: "program", Badge: "Fix now", Product: product, Version: ver, Advisory: adv, FixedVersion: fixed}
}

func TestSameStepsMakeOneGroup(t *testing.T) {
	step := fixStep{Where: `C:\a`, Command: "npm audit fix"}
	gs := groupCards([]card{
		cmdCard("vite", "5.0.0", "A1", step.Where, step.Command),
		cmdCard("cross-spawn", "7.0.0", "A2", step.Where, step.Command),
		cmdCard("nanoid", "3.0.0", "A3", step.Where, step.Command),
	})
	if len(gs) != 1 || len(gs[0].Members) != 3 {
		t.Fatalf("want 1 group of 3, got %+v", gs)
	}
	g := gs[0]
	if g.Title != "vite, cross-spawn and nanoid" {
		t.Errorf("Title = %q", g.Title)
	}
	if g.Summary != "3 advisories share this fix." {
		t.Errorf("Summary = %q", g.Summary)
	}
	if g.Show != "Show the 3 advisories" {
		t.Errorf("Show = %q", g.Show)
	}
	if !reflect.DeepEqual(g.Card.Steps, []fixStep{step}) {
		t.Errorf("Card.Steps = %v", g.Card.Steps)
	}
}

func TestDifferentFolderIsAnotherGroup(t *testing.T) {
	gs := groupCards([]card{
		cmdCard("vite", "5", "A1", `C:\a`, "npm audit fix"),
		cmdCard("nanoid", "3", "A2", `C:\b`, "npm audit fix"),
	})
	if len(gs) != 2 {
		t.Fatalf("want 2 groups, got %d", len(gs))
	}
}

// One command, one card: a note about the copies must not split a group (F4). The member whose
// note differs from the group card's keeps it; the group card shows a note only when all agree.
func TestStepsNoteDoesNotSplitAGroup(t *testing.T) {
	a := cmdCard("vite", "5", "A1", `C:\a`, "npm audit fix")
	b := cmdCard("nanoid", "3", "A2", `C:\a`, "npm audit fix")
	a.StepsNote = everyCopyNote
	gs := groupCards([]card{a, b})
	if len(gs) != 1 || len(gs[0].Members) != 2 {
		t.Fatalf("want 1 group of 2, got %+v", gs)
	}
	g := gs[0]
	if g.Card.StepsNote != "" {
		t.Errorf("group card shows %q though the members disagree", g.Card.StepsNote)
	}
	if g.Members[0].StepsNote != everyCopyNote {
		t.Errorf("the member with the note lost it: %q", g.Members[0].StepsNote)
	}
	if g.Members[1].StepsNote != "" {
		t.Errorf("the member without a note gained %q", g.Members[1].StepsNote)
	}
}

func TestSharedStepsNoteShowsOnTheGroupCardOnly(t *testing.T) {
	a := cmdCard("vite", "5", "A1", `C:\a`, "npm audit fix")
	b := cmdCard("nanoid", "3", "A2", `C:\a`, "npm audit fix")
	a.StepsNote, b.StepsNote = everyCopyNote, everyCopyNote
	g := groupCards([]card{a, b})[0]
	if g.Card.StepsNote != everyCopyNote {
		t.Errorf("group card note = %q", g.Card.StepsNote)
	}
	for _, m := range g.Members {
		if m.StepsNote != "" {
			t.Errorf("member repeats the note: %q", m.StepsNote)
		}
	}
}

// A browser finding (no steps, a note) and a product notice on the same product and version must
// stay apart, or the browser's "open the About page" line can vanish (F2).
func TestNoStepsKeyIncludesTheNote(t *testing.T) {
	a := bareCard("Chrome", "130", "A1", "131")
	b := bareCard("Chrome", "130", "A2", "131")
	b.StepsNote = browserNote
	if gs := groupCards([]card{a, b}); len(gs) != 2 {
		t.Fatalf("want 2 groups, got %d", len(gs))
	}
	if gs := groupCards([]card{b, a}); len(gs) != 2 {
		t.Fatalf("reversed: want 2 groups, got %d", len(gs))
	}
}

func TestNoStepsKeyNeverEqualsStepsKey(t *testing.T) {
	// A no-steps card whose product imitates a step string must stay in its own group.
	steps := cmdCard("vite", "5", "A1", "w", "c")
	fake := bareCard("w", "c\x1d\x1d0", "A2", "")
	if fixKey(steps) == fixKey(fake) {
		t.Fatalf("keys collide: %q", fixKey(steps))
	}
	if gs := groupCards([]card{steps, fake}); len(gs) != 2 {
		t.Fatalf("want 2 groups, got %d", len(gs))
	}
}

func TestGroupOrderFollowsFirstMember(t *testing.T) {
	gs := groupCards([]card{
		cmdCard("A", "1", "A1", "w", "x"),
		cmdCard("B", "1", "A2", "w", "y"),
		cmdCard("C", "1", "A3", "w", "x"),
	})
	if len(gs) != 2 {
		t.Fatalf("want 2 groups, got %d", len(gs))
	}
	if len(gs[0].Members) != 2 || gs[0].Members[0].Advisory != "A1" || gs[0].Members[1].Advisory != "A3" {
		t.Errorf("first group = %+v", gs[0].Members)
	}
	if gs[1].Members != nil || gs[1].Card.Advisory != "A2" {
		t.Errorf("second group = %+v", gs[1])
	}
}

func TestSingleCardStaysACard(t *testing.T) {
	c := cmdCard("vite", "5", "A1", "w", "x")
	c.Links = []linkView{{Text: "t"}}
	gs := groupCards([]card{c})
	if len(gs) != 1 || gs[0].Members != nil {
		t.Fatalf("got %+v", gs)
	}
	if !reflect.DeepEqual(gs[0].Card, c) {
		t.Errorf("card changed: %+v", gs[0].Card)
	}
}

func TestNoStepsGroupByProductAndVersion(t *testing.T) {
	gs := groupCards([]card{
		bareCard("Python", "3.14.10", "A1", "3.16.0"),
		bareCard("Python", "3.14.10", "A2", "3.14.11"),
		bareCard("Python", "3.13.1", "A3", ""),
	})
	if len(gs) != 2 {
		t.Fatalf("want 2 groups, got %d", len(gs))
	}
	g := gs[0]
	if g.Version != "Installed 3.14.10" {
		t.Errorf("Version = %q", g.Version)
	}
	want := []string{"Update to 3.16.0 or later.", "Update to 3.14.11 or later."}
	if !reflect.DeepEqual(g.Fixes, want) {
		t.Errorf("Fixes = %q", g.Fixes)
	}
	if g.Summary != "2 advisories name this installed version." {
		t.Errorf("Summary = %q", g.Summary)
	}
}

func TestTitleNamesThreeThenCounts(t *testing.T) {
	var cs []card
	for i, p := range []string{"a", "b", "c", "d", "e"} {
		cs = append(cs, cmdCard(p, "1", "A"+strconv.Itoa(i), "w", "x"))
	}
	g := groupCards(cs)[0]
	if g.Title != "a, b, c and 2 more" {
		t.Errorf("Title = %q", g.Title)
	}
	if g.Version != "" {
		t.Errorf("Version = %q", g.Version)
	}
}

func TestMembersCarryNoCommand(t *testing.T) {
	a := cmdCard("a", "1", "A1", "w", "x")
	a.StepsNote, a.StepsMore = everyCopyNote, 2
	b := cmdCard("b", "1", "A2", "w", "x")
	b.StepsNote, b.StepsMore = everyCopyNote, 2
	for _, m := range groupCards([]card{a, b})[0].Members {
		if m.Steps != nil || m.StepsNote != "" || m.StepsMore != 0 {
			t.Errorf("member keeps command: %+v", m)
		}
	}
}

func TestHiddenMemberMarksGroup(t *testing.T) {
	a := cmdCard("a", "1", "A1", "w", "x")
	b := cmdCard("b", "1", "A2", "w", "x")
	b.Hidden = true
	if !groupCards([]card{a, b})[0].Card.Hidden {
		t.Error("group not Hidden")
	}
}

func TestStaleOnlyWhenEveryMemberIs(t *testing.T) {
	a := cmdCard("a", "1", "A1", "w", "x")
	a.Stale, a.Badge = true, "Stale badge"
	b := cmdCard("b", "1", "A2", "w", "x")
	b.Badge = "Fresh badge"
	g := groupCards([]card{a, b})[0]
	if g.Card.Stale {
		t.Error("one fresh member: group must not be stale")
	}
	if g.Card.Badge != b.Badge {
		t.Errorf("Badge = %q, want the fresh member's", g.Card.Badge)
	}
	b.Stale = true
	g = groupCards([]card{a, b})[0]
	if !g.Card.Stale || g.Card.Badge != a.Badge {
		t.Errorf("all stale: Stale=%v Badge=%q", g.Card.Stale, g.Card.Badge)
	}
}

func TestNothingIsDropped(t *testing.T) {
	cs := []card{
		cmdCard("a", "1", "A1", "w", "x"), cmdCard("b", "1", "A2", "w", "x"),
		cmdCard("c", "1", "A3", "w", "y"), bareCard("P", "1", "A4", "2"),
		bareCard("P", "1", "A5", "3"), bareCard("Q", "1", "A6", ""),
		cmdCard("d", "1", "A7", "v", "x"), cmdCard("e", "1", "A8", "w", "x"),
		cmdCard("f", "1", "A9", "w", "y"),
	}
	seen := map[string]int{}
	total := 0
	for _, g := range groupCards(cs) {
		if len(g.Members) == 0 {
			total++
			seen[g.Card.Advisory]++
			continue
		}
		total += len(g.Members)
		for _, m := range g.Members {
			seen[m.Advisory]++
		}
	}
	if total != len(cs) {
		t.Errorf("total = %d, want %d", total, len(cs))
	}
	for _, c := range cs {
		if seen[c.Advisory] != 1 {
			t.Errorf("%s appears %d times", c.Advisory, seen[c.Advisory])
		}
	}
}

// An empty "What to do" line must not become an entry of its own: the page would print a blank line.
func TestEmptyFixLineIsNotListed(t *testing.T) {
	a := bareCard("Python", "3.14.10", "A1", "3.16.0")
	b := bareCard("Python", "3.14.10", "A2", "") // no fixed version and no text
	c := bareCard("Python", "3.14.10", "A3", "")
	gs := groupCards([]card{a, b, c})
	if len(gs) != 1 {
		t.Fatalf("want 1 group, got %d", len(gs))
	}
	want := []string{"Update to 3.16.0 or later."}
	if !reflect.DeepEqual(gs[0].Fixes, want) {
		t.Errorf("Fixes = %q, want %q", gs[0].Fixes, want)
	}
	all := groupCards([]card{b, c})
	if len(all[0].Fixes) != 0 {
		t.Errorf("all-empty group: Fixes = %q", all[0].Fixes)
	}
}

func TestFixesListedForAGroupWithSteps(t *testing.T) {
	a := cmdCard("Code", "1.0", "A1", "w", "winget upgrade x")
	a.FixedVersion = "2"
	b := cmdCard("Code", "1.0", "A2", "w", "winget upgrade x")
	b.FixedVersion = "3"
	g := groupCards([]card{a, b})[0]
	want := []string{"Update to 2 or later.", "Update to 3 or later."}
	if !reflect.DeepEqual(g.Fixes, want) || g.FixesNote != "" {
		t.Errorf("Fixes = %q, note = %q", g.Fixes, g.FixesNote)
	}
}

func TestMoreThanThreeFixLinesPointToTheList(t *testing.T) {
	mk := func(n int) []card {
		var cs []card
		for i := 0; i < n; i++ {
			c := cmdCard("p"+strconv.Itoa(i), "1", "A"+strconv.Itoa(i), "w", "npm audit fix")
			c.FixedVersion = strconv.Itoa(i + 2)
			cs = append(cs, c)
		}
		return cs
	}
	g := groupCards(mk(4))[0]
	if g.Fixes != nil || g.FixesNote != "Each advisory's fixed version is in the list below." {
		t.Errorf("4 lines: Fixes = %q, note = %q", g.Fixes, g.FixesNote)
	}
	g = groupCards(mk(3))[0]
	if len(g.Fixes) != 3 || g.FixesNote != "" {
		t.Errorf("3 lines: Fixes = %q, note = %q", g.Fixes, g.FixesNote)
	}
	// The same rule does not apply to a group without steps: it always lists.
	var bs []card
	for i := 0; i < 5; i++ {
		bs = append(bs, bareCard("Python", "3.14", "B"+strconv.Itoa(i), strconv.Itoa(i+2)))
	}
	if g := groupCards(bs)[0]; len(g.Fixes) != 5 || g.FixesNote != "" {
		t.Errorf("no steps, 5 lines: Fixes = %q, note = %q", g.Fixes, g.FixesNote)
	}
}

func TestSameFixLineIsListedOnce(t *testing.T) {
	g := groupCards([]card{
		bareCard("Python", "3.14.10", "A1", "3.16.0"),
		bareCard("Python", "3.14.10", "A2", "3.16.0"),
		bareCard("Python", "3.14.10", "A3", "3.14.11"),
	})[0]
	want := []string{"Update to 3.16.0 or later.", "Update to 3.14.11 or later."}
	if !reflect.DeepEqual(g.Fixes, want) {
		t.Errorf("Fixes = %q, want %q", g.Fixes, want)
	}
}

func TestCountsSayAdvisoriesAndFindings(t *testing.T) {
	// Two findings share one advisory: "3 advisories" would over-count.
	a := cmdCard("vitest", "1", "CVE-1", "w", "x")
	b := cmdCard("@vitest/mocker", "1", "CVE-1", "w", "x")
	c := cmdCard("vite", "1", "CVE-2", "w", "x")
	g := groupCards([]card{a, b, c})[0]
	if g.Summary != "2 advisories (3 findings) share this fix." {
		t.Errorf("Summary = %q", g.Summary)
	}
	if g.Show != "Show the 3 findings" {
		t.Errorf("Show = %q", g.Show)
	}
	n := groupCards([]card{bareCard("P", "1", "CVE-1", "2"), bareCard("P", "1", "CVE-1", "3")})[0]
	if n.Summary != "1 advisory (2 findings) names this installed version." || n.Show != "Show the 2 findings" {
		t.Errorf("no steps: %q / %q", n.Summary, n.Show)
	}
	// Equal counts keep the plain wording (TestSameStepsMakeOneGroup checks it exactly).
	e := groupCards([]card{cmdCard("a", "1", "A1", "w", "x"), cmdCard("b", "1", "A2", "w", "x")})[0]
	if e.Summary != "2 advisories share this fix." || e.Show != "Show the 2 advisories" {
		t.Errorf("equal: %q / %q", e.Summary, e.Show)
	}
}

func TestGroupedLineCountsFindings(t *testing.T) {
	if got := groupedLine(11, 2); got != "11 findings, grouped by fix into 2 cards." {
		t.Errorf("got %q", got)
	}
	if got := groupedLine(3, 1); got != "3 findings, grouped by fix into 1 card." {
		t.Errorf("got %q", got)
	}
}
