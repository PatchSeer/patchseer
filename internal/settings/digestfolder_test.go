package settings

import (
	"os"
	"path/filepath"
	"testing"
)

// DigestFolder finds where the page goes when the rest of settings.json cannot be used.
func TestDigestFolderSurvivesAnotherMistake(t *testing.T) {
	const home = `C:\Users\someone`
	def := filepath.Join(home, "security-digest")
	for name, c := range map[string][2]string{
		"another field is wrong": {`{"schema": "patchseer-settings@2", "always_fetch": 7, "digest_folder": "D:/digest"}`, filepath.FromSlash("D:/digest")},
		"an unknown field":       {`{"digest_folder": "D:/digest", "nope": 1}`, filepath.FromSlash("D:/digest")},
		"no folder named":        {`{"nope": 1}`, def},
		"the folder is wrong":    {`{"digest_folder": "relative"}`, def},
		"a drive root":           {`{"digest_folder": "D:/"}`, def},
		"the folder is a number": {`{"digest_folder": 7}`, def},
		"not JSON":               {`{"digest_folder": "D:/digest",`, def},
	} {
		path := filepath.Join(t.TempDir(), "settings.json")
		if err := os.WriteFile(path, []byte(c[0]), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := DigestFolder(path, home); got != c[1] {
			t.Errorf("%s: %q, want %q", name, got, c[1])
		}
	}
	if got := DigestFolder(filepath.Join(t.TempDir(), "none.json"), home); got != def {
		t.Errorf("no file: %q", got)
	}
}
