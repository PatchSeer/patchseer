package runner

import (
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"github.com/patchseer/patchseer/internal/sources"
)

// A gate's reader name is compared by its exact text (sources.Needed, and undecided in
// internal/sources/gate.go), and Gate.validate cannot know the real names: a misspelt or renamed
// reader would make its gate never match and never fail toward "installed", on every PC, without a
// word. So every readers entry in sources.json's gates (when_installed and repo_when_installed), and
// every reader name undecided hard-codes, must be the Name() of a reader in DefaultReaders.
// Building the readers reads no inventory; the folders they are built with are empty temp folders,
// so no file of this PC is read either.
func TestGateReadersExist(t *testing.T) {
	for _, k := range []string{"APPDATA", "LOCALAPPDATA", "USERPROFILE", "PROGRAMDATA"} {
		t.Setenv(k, t.TempDir())
	}
	names := map[string]bool{}
	for _, r := range DefaultReaders(setup(t), nil) {
		names[r.Name()] = true
	}
	known := slices.Sorted(maps.Keys(names))
	list, err := sources.Load()
	if err != nil {
		t.Fatal(err)
	}
	examined, gates := 0, 0
	check := func(where string, g sources.Gate) {
		gates++
		for _, name := range g.Readers {
			examined++
			if !names[name] {
				t.Errorf("%s: reader %q is not the Name() of any reader in DefaultReaders %v", where, name, known)
			}
		}
	}
	for _, s := range list {
		if s.WhenInstalled != nil {
			check(s.ID+" when_installed", *s.WhenInstalled)
		}
		for _, repo := range slices.Sorted(maps.Keys(s.RepoWhenInstalled)) {
			check(s.ID+" repo_when_installed "+repo, s.RepoWhenInstalled[repo])
		}
	}
	hardCoded := undecidedReaders(t)
	for _, name := range hardCoded {
		if !names[name] {
			t.Errorf("undecided (internal/sources/gate.go) names reader %q, which is not the Name() of any reader in DefaultReaders %v", name, known)
		}
	}
	t.Logf("examined %d reader names in %d gates of %d sources, and the %d undecided hard-codes %v, against %d readers %v",
		examined, gates, len(list), len(hardCoded), hardCoded, len(known), known)
	if examined == 0 || len(hardCoded) < 3 {
		t.Fatalf("examined %d gate reader names and %d hard-coded ones (want at least 1 and 3): the check would examine nothing", examined, len(hardCoded))
	}
}

// undecidedReaders returns the reader names undecided (internal/sources/gate.go) looks up in
// ReadersFailed by a string literal, read from its source (go test runs in this folder).
func undecidedReaders(t *testing.T) []string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), filepath.Join("..", "sources", "gate.go"), nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "undecided" {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			ix, ok := n.(*ast.IndexExpr)
			if !ok {
				return true
			}
			sel, isSel := ix.X.(*ast.SelectorExpr)
			lit, isLit := ix.Index.(*ast.BasicLit)
			if isSel && isLit && sel.Sel.Name == "ReadersFailed" && lit.Kind == token.STRING {
				if v, err := strconv.Unquote(lit.Value); err == nil {
					out = append(out, v)
				}
			}
			return true
		})
	}
	return out
}
