package report

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/inventory"
)

func rec(item, fixed string) *findings.Record {
	return &findings.Record{Finding: findings.Finding{Item: item, Fixed: fixed}}
}

func wg(id string) inventory.Item {
	return inventory.Item{Kind: inventory.KindWingetPackage, Name: id, ID: id, Source: "winget", Extra: map[string]string{"source": "winget"}}
}

func pkg(eco, name, version, source, env string) inventory.Item {
	it := inventory.Item{Kind: inventory.KindPackage, Ecosystem: eco, Name: name, Version: version, Source: source, Public: true}
	if env != "" {
		it.Extra = map[string]string{"env": env}
	}
	return it
}

// The winget ID of a program comes from the user's own translations.json entry (winget_id), never
// from a table in the code: the code must not carry one user's software list.
var configIDs = map[string]string{
	"program:acme desktop|acme, inc.": "Acme.AcmeDesktop",
	"program:tool two|two ltd":        "Two.ToolTwo",
	"program:bad id|x":                "Acme.Desktop; calc",
}

func TestProgramGetsWingetWhenTheLaptopHasIt(t *testing.T) {
	got := fixFor(rec("program:acme desktop|acme, inc.", "3.4.12"), []inventory.Item{wg("Acme.AcmeDesktop")}, configIDs)
	want := fixPlan{Steps: []fixStep{{Command: "winget upgrade --id Acme.AcmeDesktop --exact --source winget"}}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

// No winget_id in the user's config, an ID this laptop's winget list does not hold, or an ID that is
// not plain: the card keeps its text.
func TestProgramWithoutWingetKeepsText(t *testing.T) {
	inv := []inventory.Item{wg("Acme.AcmeDesktop"), wg("Acme.Desktop; calc")}
	for _, key := range []string{"program:python|python software foundation", "program:tool two|two ltd", "program:bad id|x"} {
		if got := fixFor(rec(key, "1"), inv, configIDs); !reflect.DeepEqual(got, fixPlan{}) {
			t.Errorf("%s: got %+v, want an empty plan", key, got)
		}
	}
	if got := fixFor(rec("program:acme desktop|acme, inc.", "1"), inv, nil); !reflect.DeepEqual(got, fixPlan{}) {
		t.Errorf("no config: got %+v, want an empty plan", got)
	}
}

func TestConfigIDUsesTheLaptopsCase(t *testing.T) {
	ids := map[string]string{"program:acme desktop|acme, inc.": "acme.acmedesktop"}
	got := fixFor(rec("program:acme desktop|acme, inc.", "1"), []inventory.Item{wg("Acme.AcmeDesktop")}, ids)
	if len(got.Steps) != 1 || got.Steps[0].Command != "winget upgrade --id Acme.AcmeDesktop --exact --source winget" {
		t.Errorf("got %+v", got)
	}
}

func TestWingetKeyUsesTheRealCase(t *testing.T) {
	got := fixFor(rec("winget:github.cli", "2.0"), []inventory.Item{wg("GitHub.cli")}, nil)
	if len(got.Steps) != 1 || got.Steps[0].Command != "winget upgrade --id GitHub.cli --exact --source winget" {
		t.Errorf("got %+v", got)
	}
	if got := fixFor(rec("winget:github.cli", "2.0"), nil, nil); !reflect.DeepEqual(got, fixPlan{}) {
		t.Errorf("no inventory: got %+v, want an empty plan", got)
	}
}

func TestComponentPointsToItsHost(t *testing.T) {
	got := fixFor(rec("component:docker-engine", "23.0.3"), []inventory.Item{wg("Docker.DockerDesktop")}, nil)
	want := fixPlan{
		Steps: []fixStep{{Command: "winget upgrade --id Docker.DockerDesktop --exact --source winget"}},
		Note:  "docker-engine comes with Docker Desktop: updating Docker Desktop updates it.",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestBrowserGetsTheAboutPageNote(t *testing.T) {
	for _, key := range []string{"program:google chrome|google llc", "program:brave|brave software inc"} {
		got := fixFor(rec(key, "140.0"), nil, nil)
		want := fixPlan{Note: "Open the browser's About page (Help, then About) so it updates itself, then restart it."}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %+v", key, got)
		}
	}
}

func TestWindowsGetsTheSettingsCommand(t *testing.T) {
	got := fixFor(rec("windows", ""), nil, nil)
	want := fixPlan{Steps: []fixStep{{Command: "Start-Process ms-settings:windowsupdate"}}, Note: "Install what Windows Update offers, then restart."}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v", got)
	}
}

func TestOnlyCopiesBelowTheFix(t *testing.T) {
	inv := []inventory.Item{
		pkg("PyPI", "pyasn1", "0.6.5", `C:\Users\u\AppData\Local\Python\core-64\Lib\site-packages`, "global"),
		pkg("PyPI", "pyasn1", "0.6.4", `C:\Users\u\projects\app-two\.venv\Lib\site-packages`, "venv"),
	}
	got := fixFor(rec("pkg:PyPI:pyasn1", "0.6.5"), inv, nil)
	want := fixPlan{Steps: []fixStep{{Where: `C:\Users\u\projects\app-two\.venv`,
		Command: `& 'C:\Users\u\projects\app-two\.venv\Scripts\python.exe' -m pip install --upgrade 'pyasn1'; & 'C:\Users\u\projects\app-two\.venv\Scripts\python.exe' -m pip check`}}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestGlobalPythonUsesItsOwnPython(t *testing.T) {
	inv := []inventory.Item{pkg("PyPI", "pytest", "8.0", `C:\Py\core-64\Lib\site-packages`, "global")}
	got := fixFor(rec("pkg:PyPI:pytest", "9.0"), inv, nil)
	want := []fixStep{{Where: `C:\Py\core-64`, Command: `& 'C:\Py\core-64\python.exe' -m pip install --upgrade 'pytest'; & 'C:\Py\core-64\python.exe' -m pip check`}}
	if !reflect.DeepEqual(got.Steps, want) {
		t.Errorf("got %+v", got)
	}
}

func TestVenvInUvProjectUsesTheLock(t *testing.T) {
	venv := pkg("PyPI", "pyasn1", "0.6.4", `C:\Users\u\projects\app-two\.venv\Lib\site-packages`, "venv")
	lockOther := pkg("PyPI", "certifi", "2026.1.1", `C:\Users\u\projects\app-two\uv.lock`, "")
	uv := fixStep{Where: `C:\Users\u\projects\app-two`,
		Command: `Set-Location -LiteralPath 'C:\Users\u\projects\app-two' -ErrorAction Stop; uv lock --upgrade-package 'pyasn1'; uv sync`}
	got := fixFor(rec("pkg:PyPI:pyasn1", "0.6.5"), []inventory.Item{venv, lockOther}, nil)
	if !reflect.DeepEqual(got.Steps, []fixStep{uv}) {
		t.Errorf("venv beside a uv.lock: got %+v, want %+v", got.Steps, uv)
	}
	lockSame := pkg("PyPI", "pyasn1", "0.6.4", `C:\Users\u\projects\app-two\uv.lock`, "")
	got = fixFor(rec("pkg:PyPI:pyasn1", "0.6.5"), []inventory.Item{venv, lockSame}, nil)
	if !reflect.DeepEqual(got.Steps, []fixStep{uv}) {
		t.Errorf("venv and its lock both affected: got %+v, want one step", got.Steps)
	}
}

func TestNpmLockfileGetsAuditFix(t *testing.T) {
	inv := []inventory.Item{pkg("npm", "zod", "3.25.76", `C:\Users\u\projects\app-one\package-lock.json`, "")}
	got := fixFor(rec("pkg:npm:zod", "4.6.6"), inv, nil)
	want := []fixStep{{Where: `C:\Users\u\projects\app-one`, Command: `Set-Location -LiteralPath 'C:\Users\u\projects\app-one' -ErrorAction Stop; npm audit fix`}}
	if !reflect.DeepEqual(got.Steps, want) || got.Note != "" {
		t.Errorf("got %+v", got)
	}
}

func TestUnknownFixListsEveryCopy(t *testing.T) {
	inv := []inventory.Item{
		pkg("npm", "ws", "8.0.0", `C:\p\a\package-lock.json`, ""),
		pkg("npm", "ws", "9.9.9", `C:\p\b\package-lock.json`, ""),
	}
	got := fixFor(rec("pkg:npm:ws", "not a version!"), inv, nil)
	if len(got.Steps) != 2 || got.Steps[0].Command == "" ||
		got.Note != "It could not be told which copies are affected, so every copy is listed." {
		t.Errorf("uncomparable fix: got %+v", got)
	}
}

// Review 2026-12-09, finding 5: with no fixed version there is nothing to update to. Every folder is
// shown so the copies can be found, and no command pretends to fix it.
func TestNoFixListedShowsFoldersOnly(t *testing.T) {
	inv := []inventory.Item{
		pkg("npm", "ws", "8.0.0", `C:\p\a\package-lock.json`, ""),
		pkg("PyPI", "ws", "1.0", `C:\p\b\uv.lock`, ""),
		pkg("npm", "ws", "9.9.9", `C:\p\c\package-lock.json`, ""),
	}
	got := fixFor(rec("pkg:npm:ws", ""), inv, nil)
	want := fixPlan{Steps: []fixStep{{Where: `C:\p\a`}, {Where: `C:\p\c`}},
		NoFix: true}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

// Review 2026-12-09, finding 1: the fix for a malicious package is removal: an "upgrade" could install
// its newest release. Items removed from a store or marketplace likewise.
func TestMaliciousOrRemovedGetsNoCommand(t *testing.T) {
	inv := []inventory.Item{pkg("PyPI", "foo", "1.0", `C:\p\a\.venv\Lib\site-packages`, "venv"), wg("Acme.Tool")}
	ids := map[string]string{"program:acme tool|acme": "Acme.Tool"}
	for _, c := range []struct{ item, reason string }{
		{"pkg:PyPI:foo", findings.ReasonMalicious},
		{"program:acme tool|acme", findings.ReasonMalicious},
		{"program:acme tool|acme", findings.ReasonRemovedFromStore},
		{"program:acme tool|acme", findings.ReasonRemovedFromMarketplace},
	} {
		r := rec(c.item, "")
		r.Reason = c.reason
		if got := fixFor(r, inv, ids); !reflect.DeepEqual(got, fixPlan{}) {
			t.Errorf("%s %s: got %+v, want an empty plan", c.item, c.reason, got)
		}
	}
}

// Review 2026-12-09, finding 4: a path or ID that cleaning changed is not what is on disk, so its folder
// is shown and no command is built from it. A winget package from another source gets none either.
func TestCleanedTextGetsNoCommand(t *testing.T) {
	cleaned := pkg("npm", "zod", "1.0.0", `C:\p\ab\package-lock.json`, "")
	cleaned.Extra = map[string]string{"hidden_text_removed": "1"}
	got := fixFor(rec("pkg:npm:zod", "2.0.0"), []inventory.Item{cleaned}, nil)
	if !reflect.DeepEqual(got.Steps, []fixStep{{Where: `C:\p\ab`}}) {
		t.Errorf("cleaned path: got %+v", got)
	}
	hid := wg("Acme.Tool")
	hid.Extra = map[string]string{"source": "winget", "hidden_text_removed": "1"}
	store := wg("Acme.Tool")
	store.Extra = map[string]string{"source": "msstore"}
	ids := map[string]string{"program:acme tool|acme": "Acme.Tool"}
	for name, it := range map[string]inventory.Item{"cleaned ID": hid, "other source": store} {
		if got := fixFor(rec("program:acme tool|acme", "2"), []inventory.Item{it}, ids); !reflect.DeepEqual(got, fixPlan{}) {
			t.Errorf("%s: got %+v, want an empty plan", name, got)
		}
	}
}

func TestUnsafeFolderShowsWithoutCommand(t *testing.T) {
	inv := []inventory.Item{pkg("npm", "zod", "3.0.0", `C:\Users\u\it's here\package-lock.json`, "")}
	got := fixFor(rec("pkg:npm:zod", "4.0.0"), inv, nil)
	want := []fixStep{{Where: `C:\Users\u\it's here`}}
	if !reflect.DeepEqual(got.Steps, want) {
		t.Errorf("got %+v", got)
	}
}

func TestOtherSourcesShowTheFolderOnly(t *testing.T) {
	inv := []inventory.Item{
		pkg("PyPI", "black", "1.0", `C:\p\tools\pipx\venvs\black\Lib\site-packages`, "pipx"),
		pkg("PyPI", "black", "1.0", `C:\p\app\requirements.txt`, ""),
	}
	got := fixFor(rec("pkg:PyPI:black", "2.0"), inv, nil)
	want := []fixStep{{Where: `C:\p\app`}, {Where: `C:\p\tools\pipx\venvs\black\Lib\site-packages`}}
	if !reflect.DeepEqual(got.Steps, want) {
		t.Errorf("got %+v", got)
	}
}

func TestCopiesCappedAtEight(t *testing.T) {
	var inv []inventory.Item
	for i := 0; i < 11; i++ {
		inv = append(inv, pkg("npm", "uuid", "1.0.0", fmt.Sprintf(`C:\p\app%02d\package-lock.json`, i), ""))
	}
	got := fixFor(rec("pkg:npm:uuid", "2.0.0"), inv, nil)
	if len(got.Steps) != 8 || got.More != 3 || got.Steps[0].Where != `C:\p\app00` {
		t.Errorf("got %d steps, More %d, first %+v", len(got.Steps), got.More, got.Steps)
	}
}

func TestPrivateOrOtherPackagesAreNotCopies(t *testing.T) {
	priv := pkg("npm", "zod", "1.0.0", `C:\p\a\package-lock.json`, "")
	priv.Public = false
	other := pkg("PyPI", "zod", "1.0.0", `C:\p\b\uv.lock`, "")
	if got := fixFor(rec("pkg:npm:zod", "2.0.0"), []inventory.Item{priv, other}, nil); !reflect.DeepEqual(got, fixPlan{}) {
		t.Errorf("got %+v, want an empty plan", got)
	}
}

func TestExtensionFindingsGetNoCommand(t *testing.T) {
	for _, key := range []string{"vscode:pub.ext", "browser_extension:abcdefghijklmnopabcdefghijklmnop", "claude_code", "mcp:x", "notice:winget:a.b", "reader:mcp_servers", "store:a.b"} {
		if got := fixFor(rec(key, "1"), []inventory.Item{wg("a.b")}, nil); !reflect.DeepEqual(got, fixPlan{}) {
			t.Errorf("%s: got %+v, want an empty plan", key, got)
		}
	}
}

func recWhy(item, fixed, reason string) *findings.Record {
	r := rec(item, fixed)
	r.Reason = reason
	return r
}

const acmeKey = "program:acme desktop|acme, inc."

// An advisory that says "through 8.30.1" never names the release that fixes it, so the command
// stays and the card says there may be nothing to install yet (2026-12-09: Gitleaks, GrafanaOSS).
func TestNoFixedVersionKeepsTheCommandAndSaysSo(t *testing.T) {
	for _, reason := range []string{findings.ReasonAffected, findings.ReasonExploitedAffected} {
		got := fixFor(recWhy(acmeKey, "", reason), []inventory.Item{wg("Acme.AcmeDesktop")}, configIDs)
		want := fixPlan{Steps: []fixStep{{Command: "winget upgrade --id Acme.AcmeDesktop --exact --source winget"}}, NoFix: true}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %+v, want %+v", reason, got, want)
		}
	}
}

// Most findings with no fixed version are ones whose version could not be compared: there the note
// would be false.
func TestNoFixNoteOnlyWhenAffected(t *testing.T) {
	inv := []inventory.Item{wg("Acme.AcmeDesktop")}
	for _, reason := range []string{findings.ReasonNotComparable, findings.ReasonVersionUnknown, findings.ReasonExploitedUnknown, findings.ReasonProductNotice, ""} {
		if got := fixFor(recWhy(acmeKey, "", reason), inv, configIDs); len(got.Steps) != 1 || got.NoFix {
			t.Errorf("%q: got %+v, want the command and no line", reason, got)
		}
	}
	if got := fixFor(recWhy(acmeKey, "2", findings.ReasonAffected), inv, configIDs); got.NoFix {
		t.Error("a fixed version is named, and the card says there may be none")
	}
}

func TestNoFixNoteFollowsTheHostNote(t *testing.T) {
	got := fixFor(recWhy("component:docker-engine", "", findings.ReasonAffected), []inventory.Item{wg("Docker.DockerDesktop")}, nil)
	if want := hostOf["component:docker-engine"].note; got.Note != want || !got.NoFix {
		t.Errorf("got %+v, want the note %q and NoFix", got, want)
	}
}

func TestNoFixNoteOnAGitHubRepoProgram(t *testing.T) {
	got := fixFor(recWhy("winget:github.cli", "", findings.ReasonAffected), []inventory.Item{wg("GitHub.cli")}, nil)
	if len(got.Steps) != 1 || !got.NoFix {
		t.Errorf("got %+v", got)
	}
}

const pyKey = "program:python|python software foundation"

func pyRec(installed, fixed string) *findings.Record {
	r := recWhy(pyKey, fixed, findings.ReasonAffected)
	r.Installed = installed
	return r
}

// pyItem is a Python as Windows lists it. The Python Install Manager registers its tag as the
// version ("3.14-64"); python.org's installer registers a dotted number.
func pyItem(release, version string) inventory.Item {
	return inventory.Item{Kind: inventory.KindProgram, Name: "Python " + release, Version: version,
		Publisher: "Python Software Foundation", Source: "registry"}
}

func TestPythonFromTheInstallManager(t *testing.T) {
	got := fixFor(pyRec("3.14.11", "3.16.0"), []inventory.Item{pyItem("3.14.11", "3.14-64")}, nil)
	want := fixPlan{Steps: []fixStep{{Command: "pymanager install --update 3.14-64"}}, Note: pythonLineNote}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestPythonFixInYourLineNeedsNoNote(t *testing.T) {
	inv := []inventory.Item{pyItem("3.14.11", "3.14-64")}
	if got := fixFor(pyRec("3.14.11", "3.14.12"), inv, nil); len(got.Steps) != 1 || got.Note != "" {
		t.Errorf("got %+v", got)
	}
	// 3.1 is not the line of 3.14: the dot after the line counts.
	if got := fixFor(pyRec("3.1.4", "3.14.12"), []inventory.Item{pyItem("3.1.4", "3.1-64")}, nil); got.Note != pythonLineNote {
		t.Errorf("3.1 against 3.14.12: got %+v", got)
	}
}

func TestPythonWithNoFixedVersionSaysSo(t *testing.T) {
	got := fixFor(pyRec("3.14.11", ""), []inventory.Item{pyItem("3.14.11", "3.14-64")}, nil)
	if len(got.Steps) != 1 || !got.NoFix {
		t.Errorf("got %+v", got)
	}
}

func TestPythonOrgInstallGetsNoCommand(t *testing.T) {
	got := fixFor(pyRec("3.14.11", "3.16.0"), []inventory.Item{pyItem("3.14.11", "3.14.11150.0")}, nil)
	if !reflect.DeepEqual(got, fixPlan{}) {
		t.Errorf("got %+v, want an empty plan", got)
	}
}

func TestPythonPicksTheInstalledOne(t *testing.T) {
	inv := []inventory.Item{pyItem("3.14.11", "3.14-64"), pyItem("3.13.9", "3.13-64")}
	got := fixFor(pyRec("3.13.9", "3.13.10"), inv, nil)
	if len(got.Steps) != 1 || got.Steps[0].Command != "pymanager install --update 3.13-64" {
		t.Errorf("got %+v", got)
	}
}

func TestPythonFromAnotherPublisherGetsNoCommand(t *testing.T) {
	it := pyItem("3.14.11", "3.14-64")
	it.Publisher = "Someone Else"
	if got := fixFor(pyRec("3.14.11", "3.16.0"), []inventory.Item{it}, nil); !reflect.DeepEqual(got, fixPlan{}) {
		t.Errorf("got %+v, want an empty plan", got)
	}
}

func TestCleanedPythonGetsNoCommand(t *testing.T) {
	it := pyItem("3.14.11", "3.14-64")
	it.Extra = map[string]string{"hidden_text_removed": "1"}
	if got := fixFor(pyRec("3.14.11", "3.16.0"), []inventory.Item{it}, nil); !reflect.DeepEqual(got, fixPlan{}) {
		t.Errorf("got %+v, want an empty plan", got)
	}
}

// A python.org Python that winget manages keeps the winget command its translations entry names.
func TestPythonFallsBackToWinget(t *testing.T) {
	inv := []inventory.Item{pyItem("3.14.11", "3.14.11150.0"), wg("Python.Python.3.14")}
	got := fixFor(pyRec("3.14.11", "3.16.0"), inv, map[string]string{pyKey: "Python.Python.3.14"})
	if len(got.Steps) != 1 || got.Steps[0].Command != "winget upgrade --id Python.Python.3.14 --exact --source winget" {
		t.Errorf("got %+v", got)
	}
}

// alsoIn is it read in one more place, as the inventory keeps it: the place, and its own details.
func alsoIn(it inventory.Item, place string, extra map[string]string) inventory.Item {
	it.Sources = append(append([]string{}, it.Copies()...), place)
	ce := map[string]map[string]string{place: extra}
	for k, v := range it.CopyExtra {
		ce[k] = v
	}
	it.CopyExtra = ce
	return it
}

// 2026-12-09: two projects held the same npm packages, and the card named one folder.
func TestEveryFolderOfACopyIsListed(t *testing.T) {
	it := alsoIn(pkg("npm", "zod", "3.25.76", `C:\p\bot\package-lock.json`, ""), `C:\docs\app\package-lock.json`, nil)
	got := fixFor(rec("pkg:npm:zod", "4.6.6"), []inventory.Item{it}, nil)
	want := fixPlan{Steps: []fixStep{
		{Where: `C:\docs\app`, Command: `Set-Location -LiteralPath 'C:\docs\app' -ErrorAction Stop; npm audit fix`},
		{Where: `C:\p\bot`, Command: `Set-Location -LiteralPath 'C:\p\bot' -ErrorAction Stop; npm audit fix`}}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	got = fixFor(rec("pkg:npm:zod", ""), []inventory.Item{it}, nil)
	if !reflect.DeepEqual(got.Steps, []fixStep{{Where: `C:\docs\app`}, {Where: `C:\p\bot`}}) {
		t.Errorf("no fix: got %+v", got.Steps)
	}
	if got = fixFor(rec("pkg:npm:zod", "3.25.76"), []inventory.Item{it}, nil); len(got.Steps) != 0 {
		t.Errorf("already fixed: got %+v", got.Steps)
	}
}

// Each Python copy gets its own environment's command, whatever kind the first one is.
func TestEachPythonCopyGetsItsOwnCommand(t *testing.T) {
	it := alsoIn(pkg("PyPI", "idna", "3.1", `C:\Py\core-64\Lib\site-packages`, "global"), `C:\p\app\.venv\Lib\site-packages`, map[string]string{"env": "venv"})
	it = alsoIn(it, `C:\p\uvproj\.venv\Lib\site-packages`, map[string]string{"env": "venv"})
	// The uv project's lock is itself only a later place of another package.
	lock := alsoIn(pkg("PyPI", "certifi", "2026.1.1", `C:\p\a\uv.lock`, ""), `C:\p\uvproj\uv.lock`, nil)
	got := fixFor(rec("pkg:PyPI:idna", "3.7"), []inventory.Item{it, lock}, nil)
	want := []fixStep{
		{Where: `C:\Py\core-64`, Command: pipUpgrade(`C:\Py\core-64\python.exe`, "idna")},
		{Where: `C:\p\app\.venv`, Command: pipUpgrade(`C:\p\app\.venv\Scripts\python.exe`, "idna")},
		{Where: `C:\p\uvproj`, Command: uvUpgrade(`C:\p\uvproj`, "idna")}}
	if !reflect.DeepEqual(got.Steps, want) {
		t.Errorf("got %+v, want %+v", got.Steps, want)
	}
}

// A place whose text was cleaned, or whose details an older inventory.json lacks, is shown without a
// command; the other places keep theirs.
func TestACopyThatCannotBeTrustedGetsNoCommand(t *testing.T) {
	it := alsoIn(pkg("npm", "zod", "1.0.0", `C:\p\a\package-lock.json`, ""), `C:\p\b\package-lock.json`, map[string]string{"hidden_text_removed": "1"})
	it.Sources = append(it.Sources, `C:\p\c\package-lock.json`) // no details kept
	got := fixFor(rec("pkg:npm:zod", "2.0.0"), []inventory.Item{it}, nil)
	want := []fixStep{{Where: `C:\p\a`, Command: npmAuditFix(`C:\p\a`)}, {Where: `C:\p\b`}, {Where: `C:\p\c\package-lock.json`}}
	if !reflect.DeepEqual(got.Steps, want) {
		t.Errorf("got %+v, want %+v", got.Steps, want)
	}
}
