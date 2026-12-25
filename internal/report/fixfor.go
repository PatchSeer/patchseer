package report

import (
	"sort"
	"strings"

	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/version"
)

// fixStep is one thing to do for a finding: a folder shown as text (may be empty) and a command to
// copy (may be empty: the folder is still shown when no safe command exists).
type fixStep struct{ Where, Command string }

// fixPlan is what a card shows under "What to do". More counts the copies past maxSteps.
type fixPlan struct {
	Steps []fixStep
	Note  string
	More  int
	NoFix bool // the item is affected and its advisory names no fixed version
}

const maxSteps = 8

const (
	browserNote    = "Open the browser's About page (Help, then About) so it updates itself, then restart it."
	windowsNote    = "Install what Windows Update offers, then restart."
	everyCopyNote  = "It could not be told which copies are affected, so every copy is listed."
	pythonLineNote = "The version named may be a newer Python line than yours, but Python fixes older lines too. The command installs the newest release of your line; the advisory says whether it has the fix."
)

// removalReasons are findings whose fix is removing the item, not updating it: an "upgrade" of a
// malicious package could install its newest malicious release (review 2026-12-09, Critical).
var removalReasons = map[string]bool{
	findings.ReasonMalicious:              true,
	findings.ReasonRemovedFromStore:       true,
	findings.ReasonRemovedFromMarketplace: true,
}

// cleaned says the reader removed hidden characters from the item's text, so its path or ID is not
// what is on disk: it is shown, never built into a command (spec §7.7: refused, never escaped).
func cleaned(it inventory.Item) bool { return it.Extra["hidden_text_removed"] != "" }

// hostOf is a bundled component's host program: the component is updated with it. Docker Desktop is
// already named in code by its own reader (docker_engine).
var hostOf = map[string]hostEntry{
	"component:docker-engine": {id: "Docker.DockerDesktop",
		note: "docker-engine comes with Docker Desktop: updating Docker Desktop updates it."},
}

type hostEntry struct{ id, note string }

// browserKeys update themselves: the fix is to let them, not winget.
var browserKeys = map[string]bool{
	"program:google chrome|google llc": true,
	"program:brave|brave software inc": true,
}

// fixFor picks what a card shows for one finding (spec §7.7, amended 2026-12-09). wingetIDs maps a
// program finding's item key ("program:<translations key>") to the winget_id in the user's own
// translations.json: the code carries no list of programs. An empty plan keeps the card's text.
func fixFor(r *findings.Record, inv []inventory.Item, wingetIDs map[string]string) fixPlan {
	key := r.Item
	switch {
	case removalReasons[r.Reason]:
		return fixPlan{}
	case r.NoPatch: // nothing to install: Windows Update would find nothing
		return fixPlan{}
	case key == "windows":
		return fixPlan{Steps: []fixStep{{Command: windowsUpdateCommand}}, Note: windowsNote}
	case browserKeys[key]:
		return fixPlan{Note: browserNote}
	case strings.HasPrefix(key, "winget:"):
		if id := wingetHeld(inv, strings.TrimPrefix(key, "winget:")); id != "" {
			if cmd := wingetUpgrade(id); cmd != "" {
				return withNoFix(fixPlan{Steps: []fixStep{{Command: cmd}}}, r)
			}
		}
		return fixPlan{}
	case strings.HasPrefix(key, "pkg:npm:"), strings.HasPrefix(key, "pkg:PyPI:"):
		rest := strings.TrimPrefix(key, "pkg:")
		eco, name, _ := strings.Cut(rest, ":")
		return packageFix(eco, name, r.Fixed, inv)
	}
	if key == pythonKey {
		if p := pythonFix(r, inv); len(p.Steps) > 0 {
			return p
		}
	}
	id, note := wingetIDs[key], ""
	if h, ok := hostOf[key]; ok {
		id, note = h.id, h.note
	}
	if held := wingetHeld(inv, id); held != "" {
		if cmd := wingetUpgrade(held); cmd != "" {
			return withNoFix(fixPlan{Steps: []fixStep{{Command: cmd}}, Note: note}, r)
		}
	}
	return fixPlan{}
}

// wingetHeld is the winget package ID on this laptop equal to id, ignoring case, in its own case;
// "" when winget does not hold it from its winget source, or its ID was cleaned.
func wingetHeld(inv []inventory.Item, id string) string {
	if id == "" {
		return ""
	}
	for _, it := range inv {
		if it.Kind == inventory.KindWingetPackage && it.Extra["source"] == "winget" && !cleaned(it) &&
			strings.EqualFold(it.ID, id) {
			return it.ID
		}
	}
	return ""
}

// packageFix lists the copies of one package below the fixed version, one step per folder. With no
// fixed version every folder is listed, without commands: there is nothing to update to.
func packageFix(eco, name, fixed string, inv []inventory.Item) fixPlan {
	var copies []inventory.Item
	noFix := fixed == ""
	unknown := noFix
	for _, it := range inv {
		if it.Kind != inventory.KindPackage || !it.Public || it.Ecosystem != eco || it.Name != name {
			continue
		}
		copies = append(copies, it)
		if !unknown {
			if _, ok := version.Loose(it.Version, fixed); !ok {
				unknown = true
			}
		}
	}
	var p fixPlan
	switch {
	case noFix && len(copies) > 0:
		p.NoFix = true
	case unknown && len(copies) > 0:
		p.Note = everyCopyNote
	}
	seen := map[fixStep]bool{}
	var steps []fixStep
	for _, it := range copies {
		if !unknown {
			if c, _ := version.Loose(it.Version, fixed); c >= 0 {
				continue
			}
		}
		for _, place := range it.Copies() {
			one, known := it.At(place)
			s := fixStep{Where: place}
			if known {
				s = copyStep(one, name, inv)
			}
			if noFix || cleaned(one) {
				s.Command = ""
			}
			if !seen[s] {
				seen[s] = true
				steps = append(steps, s)
			}
		}
	}
	sort.Slice(steps, func(i, j int) bool { return steps[i].Where < steps[j].Where })
	if len(steps) > maxSteps {
		p.More = len(steps) - maxSteps
		steps = steps[:maxSteps]
	}
	p.Steps = steps
	return p
}

const sitePackages = `\Lib\site-packages`

// copyStep is the folder and command for one copy of a package, chosen by where it was read.
func copyStep(it inventory.Item, name string, inv []inventory.Item) fixStep {
	src := it.Source
	env := it.Extra["env"]
	switch {
	case env == "" && strings.HasSuffix(src, `\package-lock.json`):
		dir := parentDir(src)
		return fixStep{Where: dir, Command: npmAuditFix(dir)}
	case env == "" && strings.HasSuffix(src, `\uv.lock`):
		dir := parentDir(src)
		return fixStep{Where: dir, Command: uvUpgrade(dir, name)}
	case env == "global" && strings.HasSuffix(src, sitePackages):
		root := strings.TrimSuffix(src, sitePackages)
		return fixStep{Where: root, Command: pipUpgrade(root+`\python.exe`, name)}
	case env == "venv" && strings.HasSuffix(src, sitePackages):
		venv := strings.TrimSuffix(src, sitePackages)
		project := parentDir(venv)
		if project != "" && hasSource(inv, project+`\uv.lock`) {
			return fixStep{Where: project, Command: uvUpgrade(project, name)}
		}
		return fixStep{Where: venv, Command: pipUpgrade(venv+`\Scripts\python.exe`, name)}
	case env == "":
		return fixStep{Where: parentDir(src)}
	}
	return fixStep{Where: src}
}

// parentDir is the folder holding a Windows path's last part; "" when there is none.
func parentDir(p string) string {
	i := strings.LastIndex(p, `\`)
	if i <= 0 {
		return ""
	}
	if i == 2 && p[1] == ':' { // C:\file: the drive root
		return p[:3]
	}
	return p[:i]
}

// hasSource says whether any inventory item was read from path.
func hasSource(inv []inventory.Item, path string) bool {
	for _, it := range inv {
		for _, place := range it.Copies() {
			if strings.EqualFold(place, path) {
				return true
			}
		}
	}
	return false
}

const pythonKey = "program:python|python software foundation"

// pythonFix is the update command for a Python the Python Install Manager installed, which winget
// does not manage: Windows lists it with its tag ("3.14-64") as the version. Any other Python gives
// an empty plan.
func pythonFix(r *findings.Record, inv []inventory.Item) fixPlan {
	for _, it := range inv {
		if it.Kind != inventory.KindProgram || cleaned(it) || it.Publisher != "Python Software Foundation" ||
			it.Name != "Python "+r.Installed {
			continue
		}
		m := pymanagerTag.FindStringSubmatch(it.Version)
		if m == nil {
			continue
		}
		p := fixPlan{Steps: []fixStep{{Command: pymanagerUpdate(it.Version)}}}
		if r.Fixed != "" && !strings.HasPrefix(r.Fixed, m[1]+".") {
			p.Note = pythonLineNote
		}
		return withNoFix(p, r)
	}
	return fixPlan{}
}

// withNoFix marks a plan that has a command when no fixed version was found. The
// command stays: an advisory for "through 8.30.1" never names the release that fixes it. Only a
// finding known to be affected gets it: elsewhere no fixed version means it could not be compared.
func withNoFix(p fixPlan, r *findings.Record) fixPlan {
	if r.Fixed != "" || (r.Reason != findings.ReasonAffected && r.Reason != findings.ReasonExploitedAffected) {
		return p
	}
	p.NoFix = true
	return p
}
