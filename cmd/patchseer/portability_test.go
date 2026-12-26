package main

// The portability guard (spec §1 amendment, 2026-10-20): the program holds no value of one
// person's PC or setup. It reads the program's own files (every file under cmd/ and internal/
// except tests and testdata/, all build tags, sources.json included) and checks words, string
// literals, the source list's gates, and the paths the real readers are built with.

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/patchseer/patchseer/internal/paths"
	"github.com/patchseer/patchseer/internal/runner"
	"github.com/patchseer/patchseer/internal/settings"
)

// repoRoot is the repository seen from this package's folder (go test runs in it).
const repoRoot = "../.."

const sourcesJSON = "internal/sources/sources.json"

// productWords are products and services one user happens to run: allowed in sources.json inside a
// gated entry only, never in Go code.
var productWords = regexp.MustCompile(`(?i)proton|netshield|samsung|galaxy|tailscale|sandboxie`)

// wordRules match anywhere in a program file, comments included. goOnly rules skip sources.json.
// They are the generic half of the check (sharing design §3.11): what names one person (their
// name, accounts, projects, tooling, PC) is checked by the private export check over every
// exported file, tests included, because a public list of it would publish it.
var wordRules = []struct {
	what   string
	re     *regexp.Regexp
	goOnly bool
}{
	{"a Windows user folder", regexp.MustCompile(`(?i)\b[a-z]:[\\/]+users[\\/]+`), false},
	{"a home folder", regexp.MustCompile(`(?i)[\\/]home[\\/]+[a-z]`), false},
	{"a push service address", regexp.MustCompile(`(?i)https?://ntfy\.`), false},
	{"a product name in code", productWords, true},
	// An address in a comment or a User-Agent contact. Never right after a slash or inside a longer
	// word: a URL's user part (https://pypi.org@corp.example/) and an npm version (@acme/x@1.0.0)
	// are not addresses. Go only: sources.json may name a mailing list.
	{"an e-mail address", regexp.MustCompile(`(?i)(?:^|[^/a-z0-9._%+-])[a-z0-9._%+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}\b`), true},
}

// buildOutput is what `go build` and `go test -c` leave next to the code; .gitignore keeps it out
// of the repository, and a binary holds its build machine's paths.
var buildOutput = regexp.MustCompile(`\.(exe|test|out)$|^coverage\.`)

// programFiles reads every program file under root's cmd/ and internal/ (slash paths relative to
// root). It fails when fewer than 30 .go files were read or sources.json was not among them: a
// guard that read nothing would pass.
func programFiles(t *testing.T, root string) map[string][]byte {
	t.Helper()
	files := map[string][]byte{}
	goFiles, size := 0, 0
	for _, top := range []string{"cmd", "internal"} {
		filepath.WalkDir(filepath.Join(root, top), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if d.Name() == "testdata" {
					return fs.SkipDir
				}
				return nil
			}
			if strings.HasSuffix(d.Name(), "_test.go") || buildOutput.MatchString(d.Name()) || !d.Type().IsRegular() {
				return nil
			}
			b, rerr := os.ReadFile(path)
			if rerr != nil {
				t.Errorf("cannot read %s: %v", path, rerr)
				return nil
			}
			rel, _ := filepath.Rel(root, path)
			files[filepath.ToSlash(rel)] = b
			size += len(b)
			if strings.HasSuffix(d.Name(), ".go") {
				goFiles++
			}
			return nil
		})
	}
	t.Logf("examined %d files (%d .go), %d bytes", len(files), goFiles, size)
	if _, ok := files[sourcesJSON]; goFiles < 30 || !ok {
		t.Fatalf("examined %d .go files (want at least 30), sources.json read: %v: the guard would check nothing", goFiles, ok)
	}
	return files
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// wordHits is every word-rule hit in one program file, as "rel:line: what (match)".
func wordHits(rel, text string) []string {
	var hits []string
	for n, line := range strings.Split(text, "\n") {
		for _, r := range wordRules {
			if r.goOnly && !strings.HasSuffix(rel, ".go") {
				continue
			}
			if m := r.re.FindString(line); m != "" {
				hits = append(hits, fmt.Sprintf("%s:%d: %s (%q)", rel, n+1, r.what, m))
			}
		}
	}
	return hits
}

// Words: no user name, user folder, push address, health tooling, PC build number, other project
// or (in Go) product name anywhere in the program, comments included.
func TestProgramNamesNoUserOrSetup(t *testing.T) {
	files := programFiles(t, repoRoot)
	for _, rel := range sortedKeys(files) {
		for _, h := range wordHits(rel, string(files[rel])) {
			t.Error(h)
		}
	}
}

// Each word rule, in wordRules order, catches its example and lets its near miss through.
func TestWordRulesCatchTheirExamples(t *testing.T) {
	cases := []struct{ hit, miss string }{
		{`C:\Users\someone\x`, `C:\Program Files\x`},
		{"/home/someone/x", "/homepage/x"},
		{"https://ntfy.sh/topic", "https://example.com/ntfy"},
		{"Tailscale VPN", "a tail scale"},
		{"// questions to someone@example.com", "// @acme/x@1.0.0 and https://pypi.org@corp.example/"},
	}
	if len(cases) != len(wordRules) {
		t.Fatalf("%d examples for %d rules", len(cases), len(wordRules))
	}
	for i, c := range cases {
		if h := wordHits("x.go", c.hit); len(h) != 1 || !strings.Contains(h[0], wordRules[i].what) {
			t.Errorf("rule %q: %q gave %v, want that rule once", wordRules[i].what, c.hit, h)
		}
		if h := wordHits("x.go", c.miss); len(h) != 0 {
			t.Errorf("rule %q: near miss %q gave %v", wordRules[i].what, c.miss, h)
		}
	}
	if h := wordHits("x.go", `import "github.com/patchseer/patchseer/internal/fetch"`); len(h) != 0 {
		t.Errorf("the module path is allowed: %v", h)
	}
	if h := wordHits(sourcesJSON, `"name": "Tailscale security bulletins"`); len(h) != 0 {
		t.Errorf("in sources.json a product name is judged by the gate rule, not the word rule: %v", h)
	}
}

// String literals: the folder name "projects" only in settings.DefaultRootCandidates, the plain
// defaults table, which is the one allowance. The allowance must match exactly once, so the rule
// is seen to read literals at all.
func TestNoProjectsFolderLiteralOutsideTheDefaults(t *testing.T) {
	const allowedFile, allowedVar = "internal/settings/settings.go", "DefaultRootCandidates"
	files := programFiles(t, repoRoot)
	fset := token.NewFileSet()
	literals, allowed := 0, 0
	for _, rel := range sortedKeys(files) {
		if !strings.HasSuffix(rel, ".go") {
			continue
		}
		f, err := parser.ParseFile(fset, rel, files[rel], parser.SkipObjectResolution)
		if err != nil {
			t.Errorf("%s: %v", rel, err)
			continue
		}
		inAllowance := map[*ast.BasicLit]bool{}
		ast.Inspect(f, func(n ast.Node) bool {
			if vs, ok := n.(*ast.ValueSpec); ok && rel == allowedFile && len(vs.Names) == 1 && vs.Names[0].Name == allowedVar {
				ast.Inspect(vs, func(m ast.Node) bool {
					if lit, ok := m.(*ast.BasicLit); ok {
						inAllowance[lit] = true
					}
					return true
				})
			}
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			literals++
			v, err := strconv.Unquote(lit.Value)
			if err != nil || !strings.EqualFold(strings.Trim(v, `\/`), "projects") {
				return true
			}
			if inAllowance[lit] {
				allowed++
				return true
			}
			t.Errorf("%s: the folder name %q is written into the program: project folders come from settings.json", fset.Position(lit.Pos()), v)
			return true
		})
	}
	t.Logf("examined %d string literals", literals)
	if allowed != 1 {
		t.Fatalf("the %s allowance in %s matched %d literals, want 1", allowedVar, allowedFile, allowed)
	}
}

// The source list: every source not on this list of ungated sources carries when_installed, every
// GitHub repo but llama.cpp carries a repo gate, and a product name appears only inside a gated
// entry or a gated repo.
func TestSourcesJSONGatesEveryProductSource(t *testing.T) {
	ungated := []string{
		"kev", "cve-delta", "msrc-csaf-changes", "msrc-advisories", "msrc-advisory-products", "chrome-releases-stable", "gh-advisories",
		"vsmarketplace-removed", "chrome-mal-ids", "malext-sentry",
		"simonw-prompt-injection", "embracethered", "cis-msisac", "sans-isc", "risky-bulletin", "zdi-published",
		"security-now", "risky-business",
		"bleepingcomputer", "therecord", "securityweek", "thehackernews", "darkreading",
		"windows-itpro", "windows-message-center",
		"defcon-rss", "media-defcon", "defcon-social", "ai-village", "zdi-blog", "ccc-api", "onhex-contents",
	}
	ungatedRepos := []string{"ggml-org/llama.cpp"} // no reliable install signal
	files := programFiles(t, repoRoot)
	var doc struct {
		Sources []json.RawMessage `json:"sources"`
	}
	if err := json.Unmarshal(files[sourcesJSON], &doc); err != nil || len(doc.Sources) < 30 {
		t.Fatalf("sources.json: %d sources, err %v", len(doc.Sources), err)
	}
	seen, seenRepos, gated := map[string]bool{}, map[string]bool{}, 0
	for _, raw := range doc.Sources {
		var s struct {
			ID                string                     `json:"id"`
			WhenInstalled     json.RawMessage            `json:"when_installed"`
			Repos             []string                   `json:"repos"`
			RepoWhenInstalled map[string]json.RawMessage `json:"repo_when_installed"`
		}
		if err := json.Unmarshal(raw, &s); err != nil {
			t.Fatalf("sources.json entry: %v", err)
		}
		seen[s.ID] = true
		if s.WhenInstalled != nil {
			gated++
			continue // a gated entry may name its product
		}
		if !slices.Contains(ungated, s.ID) {
			t.Errorf("%s: not on the ungated list and has no when_installed: its product is not recorded", s.ID)
		}
		var open []any // the entry without its gated repos: the part no gate covers
		for _, r := range s.Repos {
			seenRepos[r] = true
			if _, ok := s.RepoWhenInstalled[r]; ok {
				continue
			}
			open = append(open, r)
			if !slices.Contains(ungatedRepos, r) {
				t.Errorf("%s: repo %s has no repo gate: its product is not recorded", s.ID, r)
			}
		}
		var entry map[string]any
		json.Unmarshal(raw, &entry)
		delete(entry, "repo_when_installed")
		if open != nil {
			entry["repos"] = open
		} else {
			delete(entry, "repos")
		}
		b, _ := json.Marshal(entry)
		if m := productWords.FindString(string(b)); m != "" {
			t.Errorf("%s: ungated, yet names a product (%q): gate it or remove the name", s.ID, m)
		}
	}
	for _, id := range ungated {
		if !seen[id] {
			t.Errorf("the ungated list names %s, which is not in sources.json", id)
		}
	}
	for _, r := range ungatedRepos {
		if !seenRepos[r] {
			t.Errorf("the ungated repo list names %s, which no source lists", r)
		}
	}
	t.Logf("examined %d sources (%d gated) and %d GitHub repos", len(doc.Sources), gated, len(seenRepos))
}

// within: path is root or lies under it (Windows paths: case-insensitive).
func within(path, root string) bool {
	sep := string(filepath.Separator)
	return strings.HasPrefix(strings.ToLower(filepath.Clean(path))+sep, strings.ToLower(filepath.Clean(root))+sep)
}

// stringsIn calls f for every string and []string element in v, nested structs included.
func stringsIn(v reflect.Value, field string, f func(field, s string)) {
	switch v.Kind() {
	case reflect.String:
		f(field, v.String())
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.String {
			for i := 0; i < v.Len(); i++ {
				f(field, v.Index(i).String())
			}
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			stringsIn(v.Field(i), v.Type().Field(i).Name, f)
		}
	case reflect.Interface, reflect.Pointer:
		if !v.IsNil() {
			stringsIn(v.Elem(), field, f)
		}
	}
}

// Behaviour: on a stranger's PC with no settings.json, every path a real reader is built with lies
// in that user's own folders (home, LOCALAPPDATA, APPDATA, the temp folder) or under SystemRoot,
// and no string names this machine's user or home folder. The stranger's folders sit on a drive
// letter that does not exist: building the readers reads no file there and creates none.
func TestDefaultReadersLookOnlyInTheUsersFolders(t *testing.T) {
	realHome, _ := os.UserHomeDir()
	home := `Z:\Users\stranger-test`
	local, roaming, temp := home+`\AppData\Local`, home+`\AppData\Roaming`, home+`\AppData\Local\Temp`
	for k, v := range map[string]string{"USERPROFILE": home, "LOCALAPPDATA": local, "APPDATA": roaming,
		"PROGRAMDATA": `Z:\ProgramData`, "TMP": temp, "TEMP": temp, "SystemRoot": `C:\Windows`, "ProgramFiles": `Z:\Program Files`,
		"GOPRIVATE": "", "GONOPROXY": "", "GONOSUMDB": "", "GOENV": "", "PIP_CONFIG_FILE": "",
		// Set where the tests run, these are that PC's own folders (GitHub's has PIPX_HOME); the stranger has none.
		"GOROOT": "", "PIPX_HOME": "", "UV_TOOL_DIR": "", "UV_PYTHON_INSTALL_DIR": "", "npm_config_cache": "",
		"npm_config_prefix": "", "PATH": ""} { // npm's global folder is also looked for beside the npm on PATH
		t.Setenv(k, v)
	}
	if os.TempDir() != temp {
		t.Fatalf("precondition: os.TempDir() = %q, want the stranger's %q", os.TempDir(), temp)
	}
	p, err := paths.FromEnv(false)
	if err != nil {
		t.Fatal(err)
	}
	// The plain defaults, on a PC whose user keeps code in the first default folder.
	set, err := settings.Settings{}.Resolve(home, func(dir string) bool { return dir == home+`\projects` })
	if err != nil || len(set.ProjectRoots) != 1 {
		t.Fatalf("precondition: default roots %v, err %v", set.ProjectRoots, err)
	}
	// %ProgramFiles% (milestone 3d): Docker Desktop's machine-wide install, read for its bundled engine
	allowed := []string{home, local, roaming, temp, `C:\Windows`, `Z:\Program Files`}
	readers := runner.DefaultReaders(p, set.ProjectRoots)
	examined := 0
	for _, r := range readers {
		stringsIn(reflect.ValueOf(r), "", func(field, s string) {
			lower := strings.ToLower(s)
			if realHome != "" && strings.Contains(lower, strings.ToLower(realHome)) {
				t.Errorf("%T.%s = %q names this machine's user", r, field, s)
			}
			if !filepath.IsAbs(s) {
				return
			}
			examined++
			if !slices.ContainsFunc(allowed, func(a string) bool { return within(s, a) }) {
				t.Errorf("%T.%s = %q lies outside the user's own folders", r, field, s)
			}
		})
	}
	t.Logf("examined %d absolute paths in %d readers", examined, len(readers))
	if examined < 10 {
		t.Fatalf("examined %d absolute paths in %d readers, want at least 10", examined, len(readers))
	}
}
