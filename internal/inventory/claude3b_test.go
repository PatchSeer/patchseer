package inventory

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProjectsOnlyClaudeJSONIsEmpty(t *testing.T) {
	home := t.TempDir()
	os.WriteFile(filepath.Join(home, ".claude.json"), []byte(`{"numStartups":3,"projects":{"C:/code/a":{"allowedTools":[]}}}`), 0o600)
	res := (MCPServers{Home: home}).Read(context.Background())
	if !res.Empty || res.Count != 0 || res.Err != "" {
		t.Fatalf("Question 28: Claude Code with no MCP server is empty: %+v", res)
	}
	os.WriteFile(filepath.Join(home, ".claude.json"), []byte(`{"numStartups":3}`), 0o600)
	if res := (MCPServers{Home: home}).Read(context.Background()); res.Empty {
		t.Fatal("a file without Claude Code's projects object proves nothing: fail toward the floor")
	}
}

func TestNativeClaudeVersionAnchored(t *testing.T) {
	home := t.TempDir()
	os.MkdirAll(filepath.Join(home, ".local", "bin"), 0o700)
	os.WriteFile(filepath.Join(home, ".local", "bin", "claude.exe"), nil, 0o600)
	for out, want := range map[string]string{"2.1.304 (Claude Code)\n": "2.1.304", "2.1.304\n": "2.1.304", "update available: 2.1.305\n2.1.304 (Claude Code)\n": ""} {
		run := func(context.Context, string, ...string) ([]byte, error) { return []byte(out), nil }
		res := (ClaudeCodeCLI{Home: home, Run: run}).Read(context.Background())
		got := ""
		if len(res.Items) == 1 {
			got = res.Items[0].Version
		}
		if got != want || (want == "" && res.Err == "") {
			t.Errorf("%q: version %q err %q", out, got, res.Err)
		}
	}
}

// Task 11 of 3a: a nil Run uses runCommand. An empty claude.exe cannot start: a named failure, never a panic.
func TestNativeClaudeNilRunUsesRunCommand(t *testing.T) {
	home := t.TempDir()
	os.MkdirAll(filepath.Join(home, ".local", "bin"), 0o700)
	os.WriteFile(filepath.Join(home, ".local", "bin", "claude.exe"), nil, 0o600)
	res := (ClaudeCodeCLI{Home: home}).Read(context.Background())
	if !strings.HasPrefix(res.Err, "claude.exe --version failed: ") || strings.Contains(res.Err, home) {
		t.Fatalf("%q", res.Err)
	}
}

func TestGraftFolderSkippedOnlyWhenItIsGrafts(t *testing.T) {
	root := t.TempDir()
	lock := `{"lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.21","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"}}}`
	os.MkdirAll(filepath.Join(root, "mine", "graft"), 0o700)
	os.WriteFile(filepath.Join(root, "mine", "graft", "package-lock.json"), []byte(lock), 0o600)
	os.MkdirAll(filepath.Join(root, "tool", "graft"), 0o700)
	os.WriteFile(filepath.Join(root, "tool", "graft", "INDEX.md"), []byte("# graft"), 0o600)
	os.WriteFile(filepath.Join(root, "tool", "graft", "package-lock.json"), []byte(lock), 0o600)
	if res := (Lockfiles{Roots: []string{root}}).Read(context.Background()); res.Count != 1 {
		t.Fatalf("read %d lockfile entries, want 1: a folder named graft is read unless it holds Graft's INDEX.md", res.Count)
	}
}
