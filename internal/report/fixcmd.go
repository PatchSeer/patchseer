package report

import (
	"regexp"
	"strings"
	"time"

	"github.com/patchseer/patchseer/internal/osv"
)

// Update commands shown on a card (spec §7.7, amended 2026-12-09). Each comes from a fixed template
// filled only with text that passes a strict ASCII allowlist: anything else is refused, never
// escaped, because PowerShell reads curly quotes as quotes and a native tool reads a leading "-" as a
// flag. PatchSeer never runs a command: the user copies it.

// windowsUpdateCommand opens Settings at Windows Update.
const windowsUpdateCommand = "Start-Process ms-settings:windowsupdate"

var (
	wingetIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+-]{0,127}$`)
	// pymanagerTag is a Python line and its build, as the Python Install Manager names them ("3.14-64").
	pymanagerTag = regexp.MustCompile(`^([0-9]{1,2}\.[0-9]{1,3})-(32|64|arm64)$`)
	pathPattern  = regexp.MustCompile(`^[A-Za-z]:\\[A-Za-z0-9 ._\\()+-]*$`)
)

// wingetUpgrade is winget's upgrade command for one package ID, or "" for an ID that is not plain.
func wingetUpgrade(id string) string {
	if !wingetIDPattern.MatchString(id) {
		return ""
	}
	return "winget upgrade --id " + id + " --exact --source winget"
}

// pymanagerUpdate moves one Python line to its newest release with the Python Install Manager, which
// keeps the packages installed in it.
func pymanagerUpdate(tag string) string {
	if !pymanagerTag.MatchString(tag) {
		return ""
	}
	return "pymanager install --update " + tag
}

// npmAuditFix updates a project's npm dependencies within their allowed ranges, in its folder.
func npmAuditFix(dir string) string {
	if !safePath(dir) {
		return ""
	}
	return "Set-Location -LiteralPath '" + dir + "' -ErrorAction Stop; npm audit fix"
}

// uvUpgrade moves one package in a uv project's lock to its newest allowed version, then installs.
func uvUpgrade(dir, name string) string {
	if !safePath(dir) || !safeName("PyPI", name) {
		return ""
	}
	return "Set-Location -LiteralPath '" + dir + "' -ErrorAction Stop; uv lock --upgrade-package '" + name + "'; uv sync"
}

// The folder change stops the line when it fails (review 2026-12-09, checked live in PowerShell 5.1 and
// 7): without -ErrorAction Stop, a folder moved since the scan leaves the shell where it was, and the
// tool after the ";" would change whatever project that is.

// pipUpgrade upgrades one package with a given environment's own Python, then has pip check the rest:
// pip upgrades past what another installed package allows and only warns (2026-12-10).
func pipUpgrade(python, name string) string {
	if !safePath(python) || !safeName("PyPI", name) {
		return ""
	}
	pip := "& '" + python + "' -m pip "
	return pip + "install --upgrade '" + name + "'; " + pip + "check"
}

// safePath is a local drive path of plain ASCII: letters, digits, spaces and . _ - ( ) + \, with no
// ".." segment, no empty segment and no trailing backslash (except a drive root).
func safePath(p string) bool {
	if !pathPattern.MatchString(p) {
		return false
	}
	rest := p[3:]
	if rest == "" {
		return true
	}
	for _, seg := range strings.Split(rest, `\`) {
		if seg == "" || seg == ".." {
			return false
		}
	}
	return true
}

// safeName is a package name its registry allows. Every registry pattern already requires a letter, a
// digit or "@" first, so a name cannot pass as a flag ("-r").
func safeName(ecosystem, name string) bool {
	return osv.RegistryNameOK(ecosystem, name)
}

// What a command may leave undone, shown under it (spec §7.7, amended by the card-advice plan).
const (
	wingetNote = "If winget finds no upgrade, or installs a version below the fix, update from inside the program or from its maker's website: winget's list can be behind, and it cannot upgrade every kind of install."
	npmNote    = "npm audit fix changes only versions the project already allows, and may download all of its dependencies. If this is still listed after the next scan, what is left needs npm audit fix --force, which can break the project: review it first."
	pipNote    = "pip installs the new version even when another package there cannot work with it. The pip check at the end says so: if it prints anything but \"No broken requirements found.\", update the package it names too, or put the old version back."
)

// stepNotes is the notes for a card's commands, each once. It depends on the commands alone, so
// every card in a group (same steps) has the same notes.
func stepNotes(steps []fixStep) []string {
	var winget, npm, pip bool
	for _, s := range steps {
		winget = winget || strings.HasPrefix(s.Command, "winget upgrade ")
		npm = npm || strings.HasSuffix(s.Command, "; npm audit fix")
		pip = pip || strings.HasSuffix(s.Command, " -m pip check")
	}
	var notes []string
	if winget {
		notes = append(notes, wingetNote)
	}
	if npm {
		notes = append(notes, npmNote)
	}
	if pip {
		notes = append(notes, pipNote)
	}
	return notes
}

// RunNowCommand starts a scan now through the scheduled task. The task's name belongs to
// cmd/patchseer, whose test holds the two together.
const RunNowCommand = "Start-ScheduledTask -TaskName PatchSeer"

// nextScan is the line that says when a fixed item comes off the page, and the command that checks
// now. It never says "shows as fixed": only an urgent item is ever listed as resolved. With no scheduled run on record, or no next slot known, it names neither: a PC without the
// task has nothing to start.
func nextScan(in Input, loc *time.Location) (note, command string) {
	const asked = "Updated something? It comes off the lists below after the next scan"
	if in.NextScan.IsZero() || !scheduled(in) || in.Practice {
		return asked + ".", ""
	}
	return asked + ", at " + in.NextScan.In(loc).Format("15:04") + " (or when this computer wakes, if it was asleep then). " +
		"To check now, paste this into PowerShell, wait a few minutes (a scan may show no window), then refresh this page:", RunNowCommand
}

// scheduled says whether any run on record was started by the schedule.
func scheduled(in Input) bool {
	if in.Scan != nil && in.Scan.LaunchedBy == "schedule" {
		return true
	}
	for _, r := range in.Runs {
		if r.LaunchedBy == "schedule" {
			return true
		}
	}
	return false
}
