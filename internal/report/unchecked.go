package report

import (
	"fmt"
	"strings"
)

// checkedTitle is the banner of a scan that found nothing to fix and left something out for good:
// "All clear" is only for one that left out nothing (whole-program review R1, R4; 2026-12-25).
const checkedTitle = "Nothing to fix in what was checked"

// notMatchedYet stands in every section until a scan has compared something.
const notMatchedYet = "Not checked yet: no scan has finished its checks."

const maxUncheckedNames, maxUncheckedName = 300, 120

// halvedReaders counts the readers that came back with less than half of last time's items.
func halvedReaders(sc *Scan) (n int) {
	for _, r := range sc.Readers {
		if r.Status == "dropped_by_half" {
			n++
		}
	}
	return n
}

// unreadLines says, by kind, how many files were there and could not be read.
func unreadLines(sc *Scan) (lines []string) {
	project, other := 0, 0
	for _, r := range sc.Readers {
		if r.Name == "lockfiles" {
			project += r.Unread
		} else {
			other += r.Unread
		}
	}
	if project > 0 {
		lines = append(lines, countNoun(project, "project file", "project files")+" could not be read.")
	}
	if other > 0 {
		lines = append(lines, countNoun(other, "file", "files")+" listing installed software could not be read.")
	}
	return lines
}

// checkedLine says what was checked and what was not, under checkedTitle.
func checkedLine(in Input) string {
	sc := in.Scan
	var parts []string
	if n := sc.ProgramsUnchecked; n > 0 {
		total, were := sc.ProgramsChecked+n, "were"
		if sc.ProgramsChecked == 1 {
			were = "was"
		}
		with := ""
		switch {
		case sc.WindowsChecked && sc.BrowsersChecked:
			with = ", with Windows and your browsers"
		case sc.WindowsChecked:
			with = ", with Windows"
		case sc.BrowsersChecked:
			with = ", with your browsers"
		}
		noun, where := "programs", ""
		if total == 1 {
			noun = "program"
		}
		if len(in.UncheckedPrograms) > 0 {
			where = ": they are listed at the bottom of this page"
			if n == 1 {
				where = ": it is listed at the bottom of this page"
			}
		}
		parts = append(parts, fmt.Sprintf("%d of your %d %s %s checked%s. %s not checked yet%s.",
			sc.ProgramsChecked, total, noun, were, with, countNoun(n, "program is", "programs are"), where))
	}
	return strings.Join(append(parts, unreadLines(sc)...), " ")
}

// fillUnchecked lists the unchecked programs' names, one a line: cleaned, cut, and escaped by the template.
func fillUnchecked(v *view, in Input) {
	if in.Scan == nil || !in.Scan.ProgramsKnown || len(in.UncheckedPrograms) == 0 {
		return
	}
	var b strings.Builder
	for i, n := range in.UncheckedPrograms {
		if i == maxUncheckedNames {
			fmt.Fprintf(&b, "and %d more\n", len(in.UncheckedPrograms)-i)
			break
		}
		name, _ := oneLine(n)
		if r := []rune(name); len(r) > maxUncheckedName {
			name = string(r[:maxUncheckedName-1]) + string(rune(0x2026))
		}
		b.WriteString(name + "\n")
	}
	v.NotCheckedLabel = fmt.Sprintf("Not checked yet (%d)", len(in.UncheckedPrograms))
	v.NotChecked = strings.TrimSuffix(b.String(), "\n")
}
