package osv

import (
	"testing"

	"github.com/patchseer/patchseer/internal/inventory"
)

func pkg(eco, name, ver string, public bool) inventory.Item {
	return inventory.Item{Kind: inventory.KindPackage, Ecosystem: eco, Name: name, Version: ver, Public: public}
}

func TestBuildRules(t *testing.T) {
	items := []inventory.Item{
		pkg("npm", "lodash", "4.17.20", true),
		pkg("npm", "lodash", "4.17.20", true), // a second project: one query, one key
		pkg("npm", "secret-root", "1.0.0", false),
		pkg("PyPI", "requests", "2.32.3", true),
		pkg("Go", "golang.org/x/text", "v0.3.0", true),
		pkg("crates.io", "time", "0.1.0", true),
		pkg("npm", "../evil", "1.0.0", true),
		pkg("npm", "x", "", true),
		pkg("npm", "x", "1.0.0 && calc", true),
		pkg("Maven", "org.x:y", "1.0", true),
		{Kind: inventory.KindMCPServer, Name: "fs", Ecosystem: "npm", Public: true, Extra: map[string]string{"package": "@modelcontextprotocol/server-filesystem"}},
		{Kind: inventory.KindMCPServer, Name: "corp", Ecosystem: "npm", Public: false, Extra: map[string]string{"package": "@corp/x"}},
		{Kind: inventory.KindClaudeCode, Name: "claude-code", Version: "2.1.304", Public: false},
		{Kind: inventory.KindProgram, Name: "Notepad++", Version: "8.6"},
	}
	p := Build(items)
	want := []Query{
		{"Go", "golang.org/x/text", "v0.3.0"},
		{"PyPI", "requests", "2.32.3"},
		{"crates.io", "time", "0.1.0"},
		{"npm", "@anthropic-ai/claude-code", "2.1.304"},
		{"npm", "@modelcontextprotocol/server-filesystem", ""},
		{"npm", "lodash", "4.17.20"},
	}
	if len(p.Queries) != len(want) {
		t.Fatalf("queries %+v", p.Queries)
	}
	for i := range want {
		if p.Queries[i] != want[i] {
			t.Fatalf("query %d: %+v, want %+v", i, p.Queries[i], want[i])
		}
	}
	if k := p.Items[want[5]]; len(k) != 1 || k[0] != "pkg:npm:lodash" {
		t.Fatalf("item keys %v", k)
	}
	if p.NotSent["private"] != 2 || p.NotSent["not a registry name"] != 1 || p.NotSent["no version"] != 2 || p.NotSent["ecosystem not checked"] != 1 {
		t.Fatalf("not sent %v", p.NotSent)
	}
}

// Self-check plan, Task 3 (to-do 2026-12-11): Go's standard library is asked about under OSV's fixed
// name, at the version each copy reports, with one key per copy.
func stdlib(where, root, ver string) inventory.Item {
	it := inventory.Item{Kind: inventory.KindGoStdlib, Name: "stdlib", Ecosystem: "Go", Version: ver, Public: true,
		Extra: map[string]string{"where": where}}
	if root != "" {
		it.Extra["root"] = root
	}
	return it
}

func TestBuildSendsStdlib(t *testing.T) {
	p := Build([]inventory.Item{stdlib("self", "", "1.27.4"), stdlib("installed", `C:\Program Files\Go`, "1.27.4")})
	want := Query{"Go", "stdlib", "1.27.4"}
	if len(p.Queries) != 1 || p.Queries[0] != want {
		t.Fatalf("queries %+v, want only %+v", p.Queries, want)
	}
	keys := p.Items[want]
	if len(keys) != 2 || keys[0] != "go_stdlib:self" || keys[1] != `go_stdlib:installed:C:\Program Files\Go` {
		t.Fatalf("keys %v, want the self key and the installed key", keys)
	}
}

func TestBuildStdlibNeedsVersion(t *testing.T) {
	p := Build([]inventory.Item{stdlib("self", "", "")})
	if len(p.Queries) != 0 || p.NotSent[NotSentNoVersion] != 1 {
		t.Fatalf("queries %+v, not sent %v; want nothing sent, one \"no version\"", p.Queries, p.NotSent)
	}
}

// Review Focus 4: the scanner's own module and a project's copy of it are one query (ItemKey is
// name-based, so one key too: nothing is counted twice).
func TestBuildMergesSelfAndLockfileModule(t *testing.T) {
	self := pkg("Go", "golang.org/x/sys", "v0.48.0", true)
	self.Source, self.Extra = "the scanner's own build", map[string]string{"reader": "self_build"}
	lock := pkg("Go", "golang.org/x/sys", "v0.48.0", true)
	lock.Source = `C:\code\app\go.sum`
	p := Build([]inventory.Item{self, lock})
	want := Query{"Go", "golang.org/x/sys", "v0.48.0"}
	if len(p.Queries) != 1 || p.Queries[0] != want {
		t.Fatalf("queries %+v", p.Queries)
	}
	if k := p.Items[want]; len(k) != 1 || k[0] != "pkg:Go:golang.org/x/sys" {
		t.Fatalf("keys %v", k)
	}
}

// Programs never go to OSV, a Go program's registry entry included.
func TestBuildSendsNothingElseNew(t *testing.T) {
	p := Build([]inventory.Item{{Kind: inventory.KindProgram, Name: "Go Programming Language amd64 go1.27.4", Version: "1.27.4", Publisher: "https://go.dev"}})
	if len(p.Queries) != 0 || len(p.NotSent) != 0 {
		t.Fatalf("queries %+v, not sent %v; a program is neither sent nor counted", p.Queries, p.NotSent)
	}
}
