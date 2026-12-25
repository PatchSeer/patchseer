// Package osv decides what may be sent to OSV (Build: the one place that decides it) and asks OSV
// about it (Check). Spec §2.3: only public-registry package names and versions leave the laptop.
package osv

import (
	"regexp"
	"sort"

	"github.com/patchseer/patchseer/internal/inventory"
)

// Query is one package as OSV is asked about it. An empty Version asks about every version.
type Query struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
}

// Plan is everything that may be sent: the queries, sorted and without duplicates; the installed
// item keys (ItemKey) each query stands for; and how many items were not sent, by fixed reason.
type Plan struct {
	Queries []Query
	Items   map[Query][]string
	NotSent map[string]int
}

// The fixed reasons an item is not sent.
const (
	NotSentPrivate      = "private"
	NotSentNoVersion    = "no version"
	NotSentNotRegistry  = "not a registry name"
	NotSentNotChecked   = "ecosystem not checked"
	claudeCodePackage   = "@anthropic-ai/claude-code"
	claudeCodeEcosystem = "npm"
	// Go's standard library is the package "stdlib" in OSV's Go ecosystem (it is not a module path).
	stdlibEcosystem = "Go"
	stdlibPackage   = "stdlib"
)

// registryName is each checked ecosystem's package-name pattern. A name that fails it (a path, a
// URL, anything with other characters) is never sent.
var registryName = map[string]*regexp.Regexp{
	"npm":       regexp.MustCompile(`(?i)^(@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*$`),
	"PyPI":      regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`),
	"crates.io": regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`),
	"Go":        regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}(/[A-Za-z0-9._~+-]+)+$`),
}

// RegistryNameOK says whether name passes ecosystem's package-name pattern: the same rule that
// decides what may be sent to OSV. An ecosystem without a pattern passes nothing.
func RegistryNameOK(ecosystem, name string) bool {
	re, ok := registryName[ecosystem]
	return ok && re.MatchString(name)
}

var queryVersion = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_~-]{0,63}$`)

// ItemKey names an installed item without its version, so a finding resolves when it is updated
// (Task 18): pkg:<ecosystem>:<name>, mcp:<server name>, claude_code, or for Go's standard library
// go_stdlib:self (the scanner's own build) or go_stdlib:installed:<folder> (each installed Go).
func ItemKey(it inventory.Item) string {
	switch it.Kind {
	case inventory.KindGoStdlib:
		if it.Extra["where"] == "installed" {
			return "go_stdlib:installed:" + it.Extra["root"]
		}
		return "go_stdlib:self"
	case inventory.KindMCPServer:
		return "mcp:" + it.Name
	case inventory.KindClaudeCode:
		return "claude_code"
	}
	return "pkg:" + it.Ecosystem + ":" + it.Name
}

// Build is the one place that decides what may be sent to OSV: every OSV request is built from its
// Plan and nothing else. It reads packages, MCP servers, Claude Code and Go's standard library;
// other kinds are not
// counted. Rules, in order: not Public is "private"; an ecosystem OSV is not asked about here is
// "ecosystem not checked"; a name failing its ecosystem's pattern is "not a registry name"; a
// version that is not one plain token is "no version", except that an MCP server run without a
// version is sent without one (Question 26).
func Build(items []inventory.Item) Plan {
	p := Plan{Items: map[Query][]string{}, NotSent: map[string]int{}}
	for _, it := range items {
		var q Query
		anyVersion := false
		switch it.Kind {
		case inventory.KindPackage:
			if !it.Public {
				p.NotSent[NotSentPrivate]++
				continue
			}
			q = Query{Ecosystem: it.Ecosystem, Name: it.Name, Version: it.Version}
		case inventory.KindMCPServer:
			if !it.Public {
				p.NotSent[NotSentPrivate]++
				continue
			}
			q = Query{Ecosystem: it.Ecosystem, Name: it.Extra["package"], Version: it.Version}
			anyVersion = q.Version == ""
		case inventory.KindClaudeCode:
			// Claude Code is public by the npm registry's own name: its reader sets no Public flag, so
			// it is sent by kind, under that name, whatever the item says.
			q = Query{Ecosystem: claudeCodeEcosystem, Name: claudeCodePackage, Version: it.Version}
		case inventory.KindGoStdlib:
			// Go's standard library is public by kind, under OSV's fixed name, like Claude Code: the
			// name is not a module path, so it skips the Go name pattern; the version rule applies.
			q = Query{Ecosystem: stdlibEcosystem, Name: stdlibPackage, Version: it.Version}
			if !queryVersion.MatchString(q.Version) {
				p.NotSent[NotSentNoVersion]++
				continue
			}
			p.add(q, ItemKey(it))
			continue
		default:
			continue
		}
		pattern, ok := registryName[q.Ecosystem]
		switch {
		case !ok:
			p.NotSent[NotSentNotChecked]++
			continue
		case !pattern.MatchString(q.Name):
			p.NotSent[NotSentNotRegistry]++
			continue
		case !anyVersion && !queryVersion.MatchString(q.Version):
			p.NotSent[NotSentNoVersion]++
			continue
		}
		p.add(q, ItemKey(it))
	}
	sort.Slice(p.Queries, func(i, j int) bool {
		a, b := p.Queries[i], p.Queries[j]
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Version < b.Version
	})
	return p
}

// add records that query q stands for the installed item key, each query and key once.
func (p *Plan) add(q Query, key string) {
	keys, seen := p.Items[q]
	if !seen {
		p.Queries = append(p.Queries, q)
	}
	if !contains(keys, key) {
		p.Items[q] = append(keys, key)
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
