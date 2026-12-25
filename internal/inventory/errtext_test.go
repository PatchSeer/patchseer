package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// planted reports whether s names the planted user or project folder (Windows keeps the case
// of a path, but compare without it anyway).
func planted(s string) bool { return strings.Contains(strings.ToUpper(s), "PLANTED") }

// Reader errors go into status.json and /doctor rows: they must never name a folder, which
// carries the user name and project names (milestone 1 review minor 3b). Each case makes the file
// a reader opens a DIRECTORY (or otherwise unusable), so the read fails with an error that is not
// "does not exist" and that Go prints with the full path. The decode cases hold JSON of the wrong
// shape under a key that is a project folder, an MCP server, a plugin or an extension ID: Go
// 1.27's type error names the path to the bad value, map keys included (plan review security F2),
// so only fixed text and the byte offset may reach Err.
func TestReaderErrorsNameNoFolder(t *testing.T) {
	home := filepath.Join(t.TempDir(), "PLANTED-user")
	dirAt := func(parts ...string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(append([]string{home}, parts...)...), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	dirAt(".vscode", "extensions", "extensions.json")
	dirAt(".claude", "plugins", "installed_plugins.json")
	dirAt("projects", "PLANTED-project", ".mcp.json")
	dirAt("AppData", "Local", "Google", "Chrome", "User Data", "Default", "Secure Preferences")
	userData := filepath.Join(home, "AppData", "Local", "Google", "Chrome", "User Data")
	dirAt("AppData", "Roaming", "npm", "node_modules", "@anthropic-ai", "claude-code", "package.json")
	wingetLocal := filepath.Join(home, "AppData", "Local")
	dirAt("AppData", "Local", "Microsoft", "WindowsApps")
	if err := os.WriteFile(filepath.Join(wingetLocal, "Microsoft", "WindowsApps", "winget.exe"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	exportIsAFolder := func(ctx context.Context, exe string, args ...string) ([]byte, error) {
		for i, a := range args {
			if a == "--output" {
				return nil, os.MkdirAll(args[i+1], 0o700) // ReadFile then fails, not with "does not exist"
			}
		}
		return nil, nil
	}
	dec := filepath.Join(t.TempDir(), "PLANTED-user")
	typeError := map[string]any{"command": "npx", "args": "PLANTED-arg"} // args must be a list
	writeJSON(t, filepath.Join(dec, "a", ".claude.json"), map[string]any{"projects": map[string]any{
		"C:/Users/PLANTED-user/PLANTED-project": map[string]any{"mcpServers": map[string]any{"srv": typeError}}}})
	writeJSON(t, filepath.Join(dec, "b", "projects", ".mcp.json"), map[string]any{"mcpServers": map[string]any{"PLANTED-server": typeError}})
	writeJSON(t, filepath.Join(dec, "c", ".claude", "plugins", "installed_plugins.json"), map[string]any{"version": 2,
		"plugins": map[string]any{"PLANTED-plugin@market": []any{map[string]any{"version": 3}}}})
	writeJSON(t, filepath.Join(dec, "d", "Default", "Secure Preferences"), map[string]any{"extensions": map[string]any{
		"settings": map[string]any{"plantedaaaaaaaaaaaaaaaaaaaaaaaaa": map[string]any{"location": "PLANTED"}}}})
	writeJSON(t, filepath.Join(dec, "e", "npm", "node_modules", "@anthropic-ai", "claude-code", "package.json"), map[string]any{"version": 2})
	writeJSON(t, filepath.Join(dec, "f", "npm", "node_modules", "@anthropic-ai", "claude-code", "package.json"), map[string]any{"name": "x"})
	wantText := map[string]string{ // the offsets are where Go's decoder reports the bad value
		"mcp_servers_claude_json_type_error": ".claude.json is not in the expected format (byte 95)",
		"mcp_servers_mcp_json_type_error":    ".mcp.json is not in the expected format (byte 53)",
		"claude_plugins_type_error":          "installed_plugins.json is not in the expected format (byte 49)",
		"browser_type_error":                 "Default Secure Preferences is not in the expected format (byte 83); the browser may be rewriting it",
		"claude_code_type_error":             "claude-code package.json is not in the expected format (byte 12)",
		"claude_code_no_version":             "claude-code package.json has no version",
	}
	checked := 0
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	cases := []struct {
		name string
		ctx  context.Context
		r    Reader
	}{
		{"vscode", context.Background(), VSCode{Home: home}},
		{"claude_plugins", context.Background(), ClaudePlugins{Home: home}},
		{"mcp_servers", context.Background(), MCPServers{Home: home, ProjectRoots: []string{filepath.Join(home, "projects")}}},
		{"browser", context.Background(), Browser{ReaderName: "chrome", UserDataDir: userData}},
		{"claude_code", context.Background(), ClaudeCodeCLI{AppData: filepath.Join(home, "AppData", "Roaming"), Home: home}},
		{"winget_not_found", context.Background(), Winget{LocalAppData: filepath.Join(home, "nowhere"), TempDir: home}},
		{"winget_temp_folder", context.Background(), Winget{Run: exportIsAFolder, LocalAppData: wingetLocal, TempDir: filepath.Join(home, "no-such-temp")}},
		{"winget_export_unreadable", context.Background(), Winget{Run: exportIsAFolder, LocalAppData: wingetLocal, TempDir: home}},
		{"lockfiles_walk", cancelled, Lockfiles{Roots: []string{filepath.Join(home, "projects")}}},
		{"mcp_servers_claude_json_type_error", context.Background(), MCPServers{Home: filepath.Join(dec, "a")}},
		{"mcp_servers_mcp_json_type_error", context.Background(), MCPServers{Home: filepath.Join(dec, "b"), ProjectRoots: []string{filepath.Join(dec, "b", "projects")}}},
		{"claude_plugins_type_error", context.Background(), ClaudePlugins{Home: filepath.Join(dec, "c")}},
		{"browser_type_error", context.Background(), Browser{ReaderName: "chrome", UserDataDir: filepath.Join(dec, "d")}},
		{"claude_code_type_error", context.Background(), ClaudeCodeCLI{AppData: filepath.Join(dec, "e")}},
		{"claude_code_no_version", context.Background(), ClaudeCodeCLI{AppData: filepath.Join(dec, "f")}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := c.r.Read(c.ctx)
			if r.Err == "" { // a case that fails nothing proves nothing
				t.Fatalf("precondition: the reader must fail here, got %+v", r)
			}
			if planted(r.Err) {
				t.Fatalf("Err names a folder: %q", r.Err)
			}
			if want, ok := wantText[c.name]; ok {
				checked++
				if r.Err != want {
					t.Fatalf("Err = %q, want %q", r.Err, want)
				}
			}
		})
	}
	if checked != len(wantText) { // a misnamed case would skip its text check
		t.Fatalf("checked the text of %d errors, want %d", checked, len(wantText))
	}
}

// decodeError keeps only the byte offset, never Go's message, the JSON path or the value; an
// error of any other kind gets the fixed text alone.
func TestDecodeErrorKeepsOnlyTheOffset(t *testing.T) {
	var v struct{ A []string }
	typeErr := json.Unmarshal([]byte(`{"A": "PLANTED"}`), &v)
	syntaxErr := json.Unmarshal([]byte(`{"PLANTED": `), &v)
	cases := []struct {
		err  error
		want string
	}{
		{typeErr, "f.json is not in the expected format (byte 15)"},
		{syntaxErr, "f.json is not in the expected format (byte 12)"},
		{fmt.Errorf("decoding: %w", typeErr), "f.json is not in the expected format (byte 15)"},
		{errors.New("PLANTED: another kind of error"), "f.json is not valid JSON"},
	}
	for _, c := range cases {
		if got := decodeError("f.json", c.err); got != c.want || planted(got) {
			t.Errorf("decodeError(%v) = %q, want %q", c.err, got, c.want)
		}
	}
}

// A command's stderr can name installed packages (winget, Get-AppxPackage): only the exit code
// goes into a reader's Err (milestone 1 review minor 3b).
func TestCommandErrorsCarryNoStderr(t *testing.T) {
	cmd := cmdExe(t)
	stderrRunner := func(ctx context.Context, exe string, args ...string) ([]byte, error) {
		return runCommand(ctx, cmd, "/c", "echo PLANTED-pkg 1>&2 & exit 1")
	}
	_, err := stderrRunner(context.Background(), "")
	if err == nil || err.Error() != "cmd.exe exited with code 1" {
		t.Fatalf("runCommand error = %v, want exactly %q", err, "cmd.exe exited with code 1")
	}
	// A program that cannot start fails with "fork/exec <full path>: ..." (an *fs.PathError).
	missing := filepath.Join(t.TempDir(), "PLANTED-dir", "missing.exe")
	if _, err := runCommand(context.Background(), missing); err == nil || planted(err.Error()) {
		t.Fatalf("a program that cannot start: err = %v, want an error naming no folder", err)
	}
	local := t.TempDir()
	os.MkdirAll(filepath.Join(local, "Microsoft", "WindowsApps"), 0o700)
	os.WriteFile(filepath.Join(local, "Microsoft", "WindowsApps", "winget.exe"), nil, 0o600)
	for _, r := range []Reader{
		Winget{Run: stderrRunner, LocalAppData: local, TempDir: t.TempDir()},
		StoreApps{Run: stderrRunner, SystemRoot: `C:\Windows`},
	} {
		res := r.Read(context.Background())
		if res.Err == "" || !strings.Contains(res.Err, "exited with code 1") {
			t.Fatalf("%s: Err = %q, want the exit code", r.Name(), res.Err)
		}
		if planted(res.Err) {
			t.Fatalf("%s: Err carries the command's stderr: %q", r.Name(), res.Err)
		}
	}
}
