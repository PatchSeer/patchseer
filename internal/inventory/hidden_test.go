package inventory

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/patchseer/patchseer/internal/textsafe"
)

// Invisible and control characters, written as code points (never literally, never escaped).
var (
	rlo  = string(rune(0x202E))  // bidi override
	zwsp = string(rune(0x200B))  // zero-width space
	tagA = string(rune(0xE0041)) // Unicode tag character
	esc  = string(rune(0x1B))    // ESC, starts terminal escape sequences
)

// assertClean fails when any stored string of any item still holds something textsafe.Clean
// removes. It checks the fields, not JSON output: encoding/json escapes C0 bytes, so a raw ESC
// would not show in a substring search of the JSON.
func assertClean(t *testing.T, items []Item) {
	t.Helper()
	for _, it := range items {
		fields := map[string]string{"kind": string(it.Kind), "name": it.Name, "version": it.Version,
			"publisher": it.Publisher, "id": it.ID, "ecosystem": it.Ecosystem, "source": it.Source}
		for k, v := range it.Extra {
			fields["extra key "+k] = k
			fields["extra "+k] = v
		}
		for f, v := range fields {
			if _, removed := textsafe.Clean(v); removed {
				t.Errorf("%s item %q: %s %q still holds hidden characters", it.Kind, it.Name, f, v)
			}
		}
	}
}

// writeJSON writes v as JSON at path (json.Marshal keeps the invisible characters as raw UTF-8
// and escapes control characters, as real files written by other programs do).
func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func readOK(t *testing.T, r Reader) []Item {
	t.Helper()
	res := r.Read(context.Background())
	if res.Err != "" || len(res.Items) == 0 { // a case that reads nothing proves nothing
		t.Fatalf("%s: Err=%q items=%d", r.Name(), res.Err, len(res.Items))
	}
	return res.Items
}

func flagged(it Item) bool { return it.Extra["hidden_text_removed"] == "1" }

// Every reader that cleans text says so on the item (milestone 1 review minor 1): an item whose
// name hid characters is suspicious, and milestone 3b shows that flag in the digest.
func TestEveryReaderFlagsHiddenText(t *testing.T) {
	cases := []struct {
		name          string
		read          func(t *testing.T) []Item
		hidden, plain string // cleaned names of the item that must be flagged and one that must not
	}{
		{"npm lock", func(t *testing.T) []Item {
			b, _ := json.Marshal(map[string]any{"lockfileVersion": 3, "packages": map[string]any{
				"node_modules/left" + rlo + "pad": map[string]any{"version": "1.0.0", "resolved": "https://registry.npmjs.org/leftpad/-/leftpad-1.0.0.tgz"},
				"node_modules/axios":              map[string]any{"version": "1.7.2", "resolved": "https://registry.npmjs.org/axios/-/axios-1.7.2.tgz"},
			}})
			items, _, err := parseNpmLock(b)
			if err != nil {
				t.Fatal(err)
			}
			return items
		}, "leftpad", "axios"},
		{"claude plugins", func(t *testing.T) []Item {
			home := t.TempDir()
			writeJSON(t, filepath.Join(home, ".claude", "plugins", "installed_plugins.json"), map[string]any{"version": 2,
				"plugins": map[string]any{
					"super" + zwsp + "powers@x": []any{map[string]any{"scope": "user", "version": "1.0.0"}},
					"plain@x":                   []any{map[string]any{"scope": "user", "version": "2.0.0"}},
				}})
			return readOK(t, ClaudePlugins{Home: home})
		}, "superpowers@x", "plain@x"},
		{"mcp servers", func(t *testing.T) []Item {
			home := t.TempDir()
			writeJSON(t, filepath.Join(home, ".claude.json"), map[string]any{"mcpServers": map[string]any{
				"do" + tagA + "cs": map[string]any{"command": "npx", "args": []string{"-y", "@acme/docs@1.0.0"}},
				"plain":            map[string]any{"command": "npx", "args": []string{"-y", "@acme/plain@1.0.0"}},
			}})
			return readOK(t, MCPServers{Home: home})
		}, "docs", "plain"},
		{"vscode", func(t *testing.T) []Item {
			home := t.TempDir()
			writeJSON(t, filepath.Join(home, ".vscode", "extensions", "extensions.json"), []any{
				map[string]any{"identifier": map[string]any{"id": "golang.g" + zwsp + "o"}, "version": "0.47.1"},
				map[string]any{"identifier": map[string]any{"id": "ms-python.python"}, "version": "2026.1.0"},
			})
			return readOK(t, VSCode{Home: home})
		}, "golang.go", "ms-python.python"},
		{"claude code version", func(t *testing.T) []Item {
			app := t.TempDir()
			writeJSON(t, filepath.Join(app, "npm", "node_modules", "@anthropic-ai", "claude-code", "package.json"),
				map[string]any{"name": "@anthropic-ai/claude-code", "version": "2.1.0" + rlo})
			return readOK(t, ClaudeCodeCLI{AppData: app})
		}, "claude-code", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			items := c.read(t)
			assertClean(t, items)
			m := byName(items)
			if it, ok := m[c.hidden]; !ok || !flagged(it) {
				t.Fatalf("item %q (found %v) not flagged hidden_text_removed: Extra %q", c.hidden, ok, it.Extra)
			}
			if c.plain != "" && flagged(m[c.plain]) {
				t.Fatalf("plain item %q flagged: Extra %q", c.plain, m[c.plain].Extra)
			}
		})
	}
}

// Strings that were stored as read, uncleaned, until milestone 3a (milestone 1 review minor 2).
func TestStoredStringsAreCleaned(t *testing.T) {
	cases := []struct {
		name string
		read func(t *testing.T) []Item
	}{
		{"winget source name", func(t *testing.T) []Item {
			b, _ := json.Marshal(map[string]any{"Sources": []any{map[string]any{
				"SourceDetails": map[string]any{"Name": "win" + esc + "get"},
				"Packages":      []any{map[string]any{"PackageIdentifier": "Git.Git", "Version": "2.51.0"}},
			}}})
			r := parseWingetExport(b, newResult("winget"))
			if r.Err != "" {
				t.Fatal(r.Err)
			}
			return r.Items
		}},
		{"plugin scope", func(t *testing.T) []Item {
			home := t.TempDir()
			writeJSON(t, filepath.Join(home, ".claude", "plugins", "installed_plugins.json"), map[string]any{"version": 2,
				"plugins": map[string]any{"p@x": []any{map[string]any{"scope": "us" + rlo + "er", "version": "1.0.0"}}}})
			return readOK(t, ClaudePlugins{Home: home})
		}},
		{"mcp type and launcher", func(t *testing.T) []Item {
			home := t.TempDir()
			writeJSON(t, filepath.Join(home, ".claude.json"), map[string]any{"mcpServers": map[string]any{
				"srv": map[string]any{"type": "std" + esc + "io", "command": "C:/x/ev" + rlo + "il.exe"},
			}})
			return readOK(t, MCPServers{Home: home})
		}},
		{"lockfile folder", func(t *testing.T) []Item {
			root := t.TempDir()
			p := filepath.Join(root, "proj"+zwsp, "package-lock.json")
			os.MkdirAll(filepath.Dir(p), 0o700)
			if err := os.WriteFile(p, lock(t, "package-lock.json"), 0o600); err != nil {
				t.Fatal(err)
			}
			return readOK(t, Lockfiles{Roots: []string{root}})
		}},
		{"windows product name", func(t *testing.T) []Item {
			return []Item{windowsItem("22631", 4317, "23H2", "Windows 11 Pro"+esc, "Client", "x64")}
		}},
		{"windows installation type", func(t *testing.T) []Item {
			return []Item{windowsItem("22631", 4317, "23H2", "Windows 11 Pro", "Cli"+esc+"ent", "x64")}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			items := c.read(t)
			if len(items) == 0 {
				t.Fatal("precondition: the case must produce items")
			}
			assertClean(t, items)
			for _, it := range items {
				if !flagged(it) {
					t.Errorf("item %q lost hidden characters but is not flagged: Extra %q", it.Name, it.Extra)
				}
			}
		})
	}
}
