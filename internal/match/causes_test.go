package match

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every cause code in the program has a kind, so a new one cannot quietly be read as harmless.
func TestEveryCauseHasAKind(t *testing.T) {
	call := regexp.MustCompile(`\.Cause\(([^)]*)\)`)
	seen := map[string]bool{}
	for _, dir := range []string{".", "../runner"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range call.FindAllStringSubmatch(string(b), -1) {
				code := strings.Trim(m[1], `"`)
				if code == m[1] {
					t.Errorf("%s: Cause(%s) is not a fixed code", f, m[1])
				}
				seen[code] = true
				if _, ok := causeKinds[code]; !ok {
					t.Errorf("%s: %s has no kind", f, code)
				}
			}
		}
	}
	if len(seen) < 20 {
		t.Fatalf("only %d codes found: the search is broken", len(seen))
	}
	for code := range causeKinds {
		if !seen[code] {
			t.Errorf("%s has a kind and is never used", code)
		}
	}
	if KindOf("something_new") != Unfinished {
		t.Error("a code with no kind must stop an all clear")
	}
}
