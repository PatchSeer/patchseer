package legacy

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The old names, pinned by value: they are what the old install and machine still hold until
// `patchseer migrate` moves them (sharing design §3.8), so a "tidy-up" that changes one breaks the
// move.
func TestOldNamesAreExact(t *testing.T) {
	for got, want := range map[string]string{
		Folder:         "threat-forge",
		ExeName:        "threat-forge.exe",
		TaskName:       "ThreatForge",
		PushVariable:   "THREAT_FORGE_PUSH_URL",
		SettingsSchema: "threat-forge-settings@1",
		WingetPrefix:   "threat-forge-winget-",
	} {
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

// Any package may import legacy, so legacy imports nothing from the project (no cycle can form).
func TestImportsNothingFromTheProject(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	examined := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		examined++
		for _, imp := range parsed.Imports {
			if strings.Contains(imp.Path.Value, "github.com/patchseer/patchseer") {
				t.Errorf("%s imports %s: legacy must import nothing from the project", f, imp.Path.Value)
			}
		}
	}
	if examined == 0 {
		wd, _ := os.Getwd()
		t.Fatalf("examined no program file in %s", wd)
	}
}
