package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMCPNeverKeepsSecrets(t *testing.T) {
	items, n, _, err := parseMCPFile(fixture(t, filepath.Join("claude", "claude.json")), ".claude.json")
	if err != nil || n != 4 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	out, _ := json.Marshal(items)
	for _, secret := range []string{"PLANTED", "token=", "--password", "server.js", "/v1/sse"} {
		if strings.Contains(string(out), secret) {
			t.Fatalf("MCP inventory leaked %q: %s", secret, out)
		}
	}
	m := byName(items)
	if m["docs"].ID != "@acme/docs-mcp@1.4.0" || !m["docs"].Public {
		t.Fatalf("docs = %+v", m["docs"])
	}
	if m["remote"].ID != "host:mcp.example.com" {
		t.Fatalf("remote = %+v", m["remote"])
	}
	if m["local"].ID != "local:node" || m["local"].Public {
		t.Fatalf("local = %+v", m["local"])
	}
	if m["proj"].ID != "mcp-server-fetch==2025.1.1" {
		t.Fatalf("proj = %+v", m["proj"])
	}
}

// A flag's value written as a separate argument ("--api-key VALUE") must never be taken for the
// package name: package names marked public are sent to OSV (spec §2.3). An unknown launcher flag
// may take the next argument as its value, so the server is unknown and private (Question 18).
func TestMCPFlagValueIsNeverThePackage(t *testing.T) {
	cases := []struct {
		args   []string
		wantID string
	}{
		{[]string{"--api-key", "PLANTED-SEP-VALUE", "@acme/x@1.0.0"}, "unknown"},
		{[]string{"--silent", "@acme/server", "PLANTED-token"}, "unknown"}, // a switch npx knows, this program does not
		{[]string{"-y", "@acme/y@2.0.0", "--token", "PLANTED-TOKEN"}, "@acme/y@2.0.0"},
		{[]string{"--yes", "@acme/z@3.0.0"}, "@acme/z@3.0.0"},
		// Flags that NAME the package: their value is the identity, and the trailing command
		// name is never taken for a public package (final review, 2026-10-14).
		{[]string{"--from", "git+https://github.com/example-owner/PLANTED-private", "PLANTED-cmd"}, "unknown"},
		{[]string{"--from=C:/projects/PLANTED-private", "PLANTED-cmd"}, "unknown"},
		{[]string{"-p", "/home/someone/PLANTED-private", "PLANTED-cmd"}, "unknown"},
		{[]string{"--from", "mcp-server-fetch==2025.1.1", "mcp-server-fetch"}, "mcp-server-fetch==2025.1.1"},
		{[]string{"-y", "-p", "@acme/tools@1.2.0", "acme-mcp"}, "@acme/tools@1.2.0"},
		{[]string{"-y", "/home/someone/PLANTED-private/server.js"}, "unknown"}, // a path is not a package
		{[]string{"-y", "https://example.com/PLANTED"}, "unknown"},
	}
	for _, c := range cases {
		id, _, public, _ := mcpIdentity(mcpServerConfig{Command: "npx.cmd", Args: c.args})
		if id != c.wantID || strings.Contains(id, "PLANTED") || public == (c.wantID == "unknown") {
			t.Errorf("args %q: got (%q, public %v), want %q (public only if a package)", c.args, id, public, c.wantID)
		}
	}
}

// Windows MCP configs often start a server through cmd ("cmd /c npx -y pkg"): what runs is the
// program after /c, so that is named (milestone 1 review minor 4). Any other form stays
// local:cmd and private: splitting a quoted command line could take a secret for a package.
func TestMCPCmdWrapperIsUnwrapped(t *testing.T) {
	cases := []struct {
		command            string
		args               []string
		wantID, wantLaunch string
		wantPublic         bool
	}{
		{"cmd", []string{"/c", "npx", "-y", "@acme/x@1.0.0"}, "@acme/x@1.0.0", "npx", true},
		{`C:\Windows\System32\cmd.exe`, []string{"/C", "uvx", "mcp-server-fetch==2025.1.1"}, "mcp-server-fetch==2025.1.1", "uvx", true},
		{"cmd", []string{"/c", "npx", "--api-key", "PLANTED", "@acme/y@2.0.0"}, "unknown", "npx", false},
		{"cmd", []string{"/c", "npx", "--silent", "@acme/server", "PLANTED-token"}, "unknown", "npx", false},
		{"cmd", []string{"/c", "npx -y PLANTED-pkg"}, "local:cmd", "cmd", false}, // one quoted string: never split
		{"cmd", []string{"/c", `C:\tools\PLANTED\srv.exe`}, "local:srv", "srv", false},
		{"cmd", []string{"/k", "npx", "-y", "@acme/x@1.0.0"}, "local:cmd", "cmd", false},
		{"cmd", []string{"/s", "/c", "npx", "-y", "@acme/x@1.0.0"}, "local:cmd", "cmd", false},
	}
	for _, c := range cases {
		id, launcher, public, _ := mcpIdentity(mcpServerConfig{Command: c.command, Args: c.args})
		if id != c.wantID || launcher != c.wantLaunch || public != c.wantPublic {
			t.Errorf("%s %q: got (%q, %q, %v), want (%q, %q, %v)", c.command, c.args, id, launcher, public, c.wantID, c.wantLaunch, c.wantPublic)
		}
		if planted(id) || planted(launcher) { // case-insensitive: the launcher is lowercased
			t.Errorf("%s %q: a secret or private path reached the identity: %q / %q", c.command, c.args, id, launcher)
		}
	}
}

// Only a short list of launcher options is known to take a value that never names the package
// (a log level, a cache folder, a Python version): that value is skipped (Question 18). For uvx,
// -p is --python; for npx-style launchers -p and --package name the package. Options after a
// package flag are still read, up to the command (plan re-review).
func TestMCPKnownLauncherValuesAreSkipped(t *testing.T) {
	cases := []struct {
		command string
		args    []string
		wantID  string
	}{
		{"uvx", []string{"-p", "3.12", "mcp-server-fetch"}, "mcp-server-fetch"},
		{"uvx", []string{"--python", "3.12", "mcp-server-fetch"}, "mcp-server-fetch"},
		{"uvx", []string{"--python=3.12", "mcp-server-fetch"}, "mcp-server-fetch"},
		{"uvx", []string{"--python-preference", "only-managed", "--cache-dir", "D:/uv-cache", "mcp-server-fetch"}, "mcp-server-fetch"},
		{"npx.cmd", []string{"--loglevel", "silent", "-y", "@acme/x@1.0.0"}, "@acme/x@1.0.0"},
		{"npx.cmd", []string{"--loglevel=silent", "@acme/x@1.0.0"}, "@acme/x@1.0.0"}, // the value is attached: nothing to skip
		{"npx.cmd", []string{"--cache", "D:/npm-cache", "@acme/x@1.0.0"}, "@acme/x@1.0.0"},
		{"npx.cmd", []string{"-p", "@acme/tools@1.2.0", "acme-mcp"}, "@acme/tools@1.2.0"},
		{"npx.cmd", []string{"--package=@acme/tools@1.2.0", "acme-mcp"}, "@acme/tools@1.2.0"},
		{"npx.cmd", []string{"-p", "@acme/tools@1.2.0", "-y", "acme-mcp"}, "@acme/tools@1.2.0"},
		{"npx.cmd", []string{"-p", "@acme/tools@1.2.0"}, "@acme/tools@1.2.0"}, // no command after it
		{"uvx", []string{"--from", "mcp-server-fetch==2025.1.1", "--python", "3.12", "mcp-server-fetch"}, "mcp-server-fetch==2025.1.1"},
	}
	for _, c := range cases {
		id, _, public, _ := mcpIdentity(mcpServerConfig{Command: c.command, Args: c.args})
		if id != c.wantID || !public || planted(id) {
			t.Errorf("%s %q: got (%q, public %v), want (%q, public)", c.command, c.args, id, public, c.wantID)
		}
	}
}

// A launcher pointed at another registry or package index (or at an npm config file or prefix
// folder, which can name one) may install a private package: the server is unknown and private,
// with or without "=" (plan review security F4). So is any flag this program does not know,
// attached value or not, and wherever it stands before the command, after a package flag too
// (Question 18: fail closed; plan re-review).
func TestMCPRegistryOrIndexFlagIsPrivate(t *testing.T) {
	cases := []struct {
		command string
		args    []string
	}{
		{"npx.cmd", []string{"--other-flag=PLANTED-value", "@acme/x@1.0.0"}},
		{"npx.cmd", []string{"--reg=https://npm.corp.example", "@corp/tool@1.0.0"}}, // npm's shorthand for --registry
		{"npx.cmd", []string{"-y", "--@corp:registry=https://npm.pkg.github.com", "@corp/tool@1.0.0"}},
		{"npx.cmd", []string{"--globalconfig=D:/cfg/npmrc", "@corp/tool@1.0.0"}},
		{"npx.cmd", []string{"--globalconfig", "D:/cfg/npmrc", "@corp/tool@1.0.0"}},
		{"npx.cmd", []string{"--prefix", "D:/corp", "@corp/tool@1.0.0"}}, // npm then reads D:/corp/etc/npmrc
		{"uvx", []string{"--config-file=D:/cfg/uv.toml", "corp-tool"}},
		{"uvx", []string{"--from", "corp-tool", "--index-url", "https://pypi.corp.example/simple", "corp-tool"}},
		{"uvx", []string{"--from=corp-tool", "--index=corp=https://pypi.corp.example/simple", "corp-tool"}},
		{"npx.cmd", []string{"-p", "@corp/tool@1.0.0", "--registry", "https://npm.corp.example", "corp-mcp"}},
		{"npx.cmd", []string{"--package=@corp/tool@1.0.0", "--registry=https://npm.corp.example", "corp-tool"}},
		{"npx.cmd", []string{"-p", "@corp/tool@1.0.0", "--other", "PLANTED-value", "corp-mcp"}},
		{"npx.cmd", []string{"-p", "@acme/a@1.0.0", "-p"}}, // a package flag left without its value
		{"npx.cmd", []string{"--registry", "https://npm.corp.example", "@corp/tool@1.0.0"}},
		{"npx.cmd", []string{"-y", "--registry=https://npm.corp.example", "@corp/tool@1.0.0"}},
		{"npx.cmd", []string{"--userconfig", "D:/cfg/corp.npmrc", "@corp/tool@1.0.0"}},
		{"npx.cmd", []string{"--userconfig=D:/cfg/corp.npmrc", "@corp/tool@1.0.0"}},
		{"cmd", []string{"/c", "npx", "--registry=https://npm.corp.example", "@corp/tool@1.0.0"}},
		{"uvx", []string{"--index-url", "https://pypi.corp.example/simple", "corp-tool"}},
		{"uvx", []string{"--index-url=https://pypi.corp.example/simple", "corp-tool"}},
		{"uvx", []string{"-i", "https://pypi.corp.example/simple", "corp-tool"}},
		{"uvx", []string{"--extra-index-url=https://pypi.corp.example/simple", "corp-tool"}},
		{"uvx", []string{"--index", "corp=https://pypi.corp.example/simple", "corp-tool"}},
		{"uvx", []string{"--index=corp=https://pypi.corp.example/simple", "corp-tool"}},
		{"uvx", []string{"--default-index=https://pypi.corp.example/simple", "corp-tool"}},
		{"uvx", []string{"--find-links=D:/wheels", "corp-tool"}},
		{"uvx", []string{"-f", "D:/wheels", "corp-tool"}},
	}
	for _, c := range cases {
		id, _, public, _ := mcpIdentity(mcpServerConfig{Command: c.command, Args: c.args})
		if id != "unknown" || public {
			t.Errorf("%s %q: got (%q, public %v), want (\"unknown\", private)", c.command, c.args, id, public)
		}
	}
}

// A project's .mcp.json is found through ~/.claude.json's "projects" map wherever the project
// lives (portability P02). The folder names only open files: never stored, printed or in an error.
func TestMCPProjectConfigsFoundThroughClaudeJSON(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	projA := filepath.Join(base, "elsewhere", "PLANTED-proj-a") // holds a .mcp.json
	projB := filepath.Join(base, "elsewhere", "PLANTED-proj-b") // exists, holds none
	projC := filepath.Join(base, "stale", "PLANTED-proj-c")     // its .mcp.json cannot be read
	os.MkdirAll(projB, 0o700)
	os.MkdirAll(filepath.Join(projC, ".mcp.json"), 0o700)
	writeJSON(t, filepath.Join(projA, ".mcp.json"), map[string]any{"mcpServers": map[string]any{
		"proj-a-srv": map[string]any{"command": "npx", "args": []string{"-y", "@acme/a@1.0.0"}}}})
	writeJSON(t, filepath.Join(home, ".claude.json"), map[string]any{"projects": map[string]any{
		filepath.ToSlash(projA):          map[string]any{}, // Claude Code writes forward slashes
		filepath.ToSlash(projB):          map[string]any{"mcpServers": map[string]any{}},
		filepath.ToSlash(projC):          map[string]any{}, // a stale or locked folder: counted, not a failure
		"//localhost/PLANTED-share/proj": map[string]any{}, // a network share is never opened
	}})
	r := MCPServers{Home: home}.Read(context.Background())
	out, _ := json.Marshal(r.Items)
	if r.Err != "" || r.Count != 1 || len(r.Items) != 1 || r.Items[0].Name != "proj-a-srv" {
		t.Fatalf("Err=%q Count=%d items=%s: want the server from the project's .mcp.json", r.Err, r.Count, out)
	}
	if planted(string(out)) || planted(r.Err) {
		t.Fatalf("a project folder name was kept: %s %q", out, r.Err)
	}
	if r.Skipped["project folder on a network share not read"] != 1 || r.Skipped["project .mcp.json named by .claude.json unreadable"] != 1 {
		t.Fatalf("Skipped = %v, want the network share and the unreadable file counted", r.Skipped)
	}
	if r.Units != 2 { // ~/.claude.json and proj-a's .mcp.json (Question 43)
		t.Fatalf("Units = %d, want the 2 files read", r.Units)
	}
	if r.Unread != 2 { // the network share and the unreadable file were not read (Question 42)
		t.Fatalf("Unread = %d, want 2", r.Unread)
	}
	// The same project also found under a project root is read once, not twice.
	r = MCPServers{Home: home, ProjectRoots: []string{filepath.Dir(projA)}}.Read(context.Background())
	if r.Err != "" || r.Count != 1 {
		t.Fatalf("project also under a root: Err=%q Count=%d, want 1 (deduplicated)", r.Err, r.Count)
	}
}

// Readers set Empty only on positive evidence: the list is in the file and has nothing in it. A
// file without the key, or with null, proves nothing, so its zero still meets the floor rules.
func TestEmptyConfigListsAreMarkedEmpty(t *testing.T) {
	plugins := func(h string) Reader { return ClaudePlugins{Home: h} }
	mcp := func(h string) Reader { return MCPServers{Home: h} }
	vscode := func(h string) Reader { return VSCode{Home: h} }
	pluginsFile := filepath.Join(".claude", "plugins", "installed_plugins.json")
	vscodeFile := filepath.Join(".vscode", "extensions", "extensions.json")
	cases := []struct {
		name      string
		reader    func(home string) Reader
		rel, body string
		want      bool
	}{
		{"plugins {}", plugins, pluginsFile, `{"version":2,"plugins":{}}`, true},
		{"plugins key absent", plugins, pluginsFile, `{"version":2}`, false},
		{"mcp top-level {}", mcp, ".claude.json", `{"mcpServers":{}}`, true},
		{"mcp project {}", mcp, ".claude.json", `{"projects":{"proj":{"mcpServers":{}}}}`, true},
		{"mcp key absent", mcp, ".claude.json", `{"other":1}`, false},
		{"mcp null", mcp, ".claude.json", `{"mcpServers":null}`, false},
		{"vscode []", vscode, vscodeFile, `[]`, true},
		{"vscode null", vscode, vscodeFile, `null`, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			home := t.TempDir()
			p := filepath.Join(home, c.rel)
			os.MkdirAll(filepath.Dir(p), 0o700)
			if err := os.WriteFile(p, []byte(c.body), 0o600); err != nil {
				t.Fatal(err)
			}
			r := c.reader(home).Read(context.Background())
			if r.Err != "" || !r.Present || r.Count != 0 {
				t.Fatalf("precondition: a present, readable file with no entries: %+v", r)
			}
			if r.Empty != c.want {
				t.Fatalf("Empty = %v, want %v", r.Empty, c.want)
			}
		})
	}
	// A project file that could not be read may list servers: the list is not known to be empty.
	t.Run("mcp {} beside an unreadable project file", func(t *testing.T) {
		home := t.TempDir()
		proj := filepath.Join(home, "proj")
		os.MkdirAll(filepath.Join(proj, ".mcp.json"), 0o700) // a folder: cannot be read
		writeJSON(t, filepath.Join(home, ".claude.json"), map[string]any{"mcpServers": map[string]any{},
			"projects": map[string]any{filepath.ToSlash(proj): map[string]any{}}})
		r := MCPServers{Home: home}.Read(context.Background())
		if r.Err != "" || r.Count != 0 || r.Skipped["project .mcp.json named by .claude.json unreadable"] != 1 {
			t.Fatalf("precondition: %+v", r)
		}
		if r.Empty {
			t.Fatal("Empty set although a file was not read")
		}
	})
}

func TestClaudePlugins(t *testing.T) {
	home := t.TempDir()
	p := filepath.Join(home, ".claude", "plugins")
	os.MkdirAll(p, 0o700)
	os.WriteFile(filepath.Join(p, "installed_plugins.json"), fixture(t, filepath.Join("claude", "installed_plugins.json")), 0o600)
	r := ClaudePlugins{Home: home}.Read(context.Background())
	if r.Err != "" || r.Count != 1 || r.Items[0].Name != "superpowers@claude-plugins-official" || r.Items[0].Version != "6.4.1" || r.Units != 1 {
		t.Fatalf("got %+v", r)
	}
}

func TestClaudeCodeDesktopBundleNewestOnly(t *testing.T) { // Review Focus 2, Question 49; probe finding 6
	local := t.TempDir()
	base := filepath.Join(local, "Claude-Data", "claude_pzs8sxrjxfjjc", "claude-code")
	for _, v := range []string{"2.1.9", "2.1.308"} { // lexically 2.1.9 sorts after 2.1.308: Dotted must decide
		os.MkdirAll(filepath.Join(base, v, "abc123"), 0o700)
		os.WriteFile(filepath.Join(base, v, "abc123", "claude.exe"), []byte("MZ"), 0o600)
	}
	os.MkdirAll(filepath.Join(base, "2.2.0", "def456"), 0o700) // downloading: no claude.exe yet
	res := ClaudeCodeCLI{AppData: t.TempDir(), Home: t.TempDir(), LocalAppData: local}.Read(context.Background())
	if res.Err != "" || res.Count != 1 || len(res.Items) != 1 {
		t.Fatalf("%+v", res)
	}
	if it := res.Items[0]; it.Kind != KindClaudeCode || it.Version != "2.1.308" || it.Source != "desktop-app" || it.ID != "npm:@anthropic-ai/claude-code@2.1.308" {
		t.Fatalf("%+v", it)
	}
	if res.Skipped["older desktop-app Claude Code kept"] != 1 || res.Skipped["desktop-app Claude Code folder without claude.exe"] != 1 {
		t.Fatalf("skipped %v", res.Skipped)
	}
}

func TestClaudeCodeDesktopBundleBesideNpm(t *testing.T) {
	appData, local := t.TempDir(), t.TempDir()
	os.MkdirAll(filepath.Join(appData, "npm", "node_modules", "@anthropic-ai", "claude-code"), 0o700)
	os.WriteFile(filepath.Join(appData, "npm", "node_modules", "@anthropic-ai", "claude-code", "package.json"), []byte(`{"name":"@anthropic-ai/claude-code","version":"2.1.304"}`), 0o600)
	os.MkdirAll(filepath.Join(local, "Claude-Data", "x", "claude-code", "2.1.308", "h"), 0o700)
	os.WriteFile(filepath.Join(local, "Claude-Data", "x", "claude-code", "2.1.308", "h", "claude.exe"), []byte("MZ"), 0o600)
	res := ClaudeCodeCLI{AppData: appData, Home: t.TempDir(), LocalAppData: local}.Read(context.Background())
	if res.Count != 2 || res.Items[0].Source == res.Items[1].Source {
		t.Fatalf("%+v", res)
	}
	if res := (ClaudeCodeCLI{AppData: t.TempDir(), Home: t.TempDir(), LocalAppData: t.TempDir()}).Read(context.Background()); res.Present {
		t.Fatalf("nothing installed: %+v", res)
	}
}

func TestMCPServerWithoutVersionTakesTheNpxCacheVersion(t *testing.T) {
	home, cache := t.TempDir(), t.TempDir()
	npxEntry(t, cache, "aaaaaaaaaaaaaaaa", "qrcode", "^1.5.4", "1.5.4", "https://registry.npmjs.org/qrcode/-/qrcode-1.5.4.tgz", true)
	npxEntry(t, cache, "bbbbbbbbbbbbbbbb", "tsx", "^4.0.0", "4.0.0", "https://registry.npmjs.org/tsx/-/tsx-4.0.0.tgz", true)
	npxEntry(t, cache, "cccccccccccccccc", "tsx", "^4.23.12", "4.23.12", "https://registry.npmjs.org/tsx/-/tsx-4.23.12.tgz", true)
	// a package whose scope's registry is private (npm configuration), though a copy sits in the cache
	npxEntry(t, cache, "dddddddddddddddd", "@corp/qrcode", "^1.0.0", "1.0.0", "https://registry.npmjs.org/@corp/qrcode/-/qrcode-1.0.0.tgz", true)
	writeRaw(t, filepath.Join(home, ".claude.json"), `{"mcpServers":{
		"q":{"command":"npx","args":["-y","qrcode"]},
		"t":{"command":"npx","args":["-y","tsx"]},
		"v":{"command":"npx","args":["-y","qrcode@1.4.0"]},
		"p":{"command":"npx","args":["-y","@corp/qrcode"]}}}`)
	res := MCPServers{Home: home, NpmCache: cache,
		Launchers: LauncherConfig{Npm: NpmRegistries{Scopes: map[string]bool{"@corp": true}}}}.Read(context.Background())
	by := map[string]Item{}
	for _, it := range res.Items {
		by[it.Name] = it
	}
	if by["q"].Version != "1.5.4" || by["q"].Extra["version_from"] != "npx cache" {
		t.Fatalf("one cached version: %+v", by["q"])
	}
	if by["t"].Version != "" || res.Skipped["npx cache ambiguous"] != 1 {
		t.Fatalf("two cached versions: %+v skipped %v", by["t"], res.Skipped)
	}
	if by["v"].Version != "1.4.0" || by["v"].Extra["version_from"] != "" {
		t.Fatalf("a versioned server is untouched: %+v", by["v"])
	}
	if by["p"].Public || by["p"].Version != "" { // a private server never takes a cached version
		t.Fatalf("a private server: %+v", by["p"])
	}
}

func TestMCPUvxWithExtrasAreCheckedPackages(t *testing.T) { // Review Focus 3
	home := t.TempDir()
	writeRaw(t, filepath.Join(home, ".claude.json"), `{"mcpServers":{"s":{"command":"uvx","args":["--with","requests==2.32.3","--with","./local-pkg","--with=mcp[cli]","mcp-server-x"]}}}`)
	res := MCPServers{Home: home}.Read(context.Background())
	var server, extra *Item
	for i := range res.Items {
		switch res.Items[i].Kind {
		case KindMCPServer:
			server = &res.Items[i]
		case KindPackage:
			extra = &res.Items[i]
		}
	}
	if server == nil || !server.Public || server.Extra["package"] != "mcp-server-x" {
		t.Fatalf("server %+v", server)
	}
	if extra == nil || extra.Name != "requests" || extra.Version != "2.32.3" || extra.Ecosystem != "PyPI" || !extra.Public || extra.Extra["mcp_extra"] != "1" || extra.Extra["server"] != "s" {
		t.Fatalf("extra %+v", extra)
	}
	if len(res.Items) != 2 || res.Skipped["uvx --with value not a registry package"] != 2 {
		t.Fatalf("%d items, skipped %v", len(res.Items), res.Skipped)
	}
}

func TestMCPNpmRangeSpecIsNoVersion(t *testing.T) { // second 3b review M6
	for spec, want := range map[string]string{"pkg@1": "", "pkg@1.2": "", "pkg@1.2.3": "1.2.3", "pkg@1.2.3-beta.1": "1.2.3-beta.1", "@s/pkg@2": ""} {
		if _, _, v := mcpPackage(spec, "npx"); v != want {
			t.Errorf("%s: version %q, want %q", spec, v, want)
		}
	}
	if _, _, v := mcpPackage("pkg==1.2", "uvx"); v != "1.2" {
		t.Errorf("a PyPI == pin with two parts is exact: %q", v)
	}
}

func TestClaudePluginsUnknownFormatFailsLoud(t *testing.T) {
	home := t.TempDir()
	p := filepath.Join(home, ".claude", "plugins")
	os.MkdirAll(p, 0o700)
	os.WriteFile(filepath.Join(p, "installed_plugins.json"), []byte(`{"version":3,"plugins":{}}`), 0o600)
	if r := (ClaudePlugins{Home: home}).Read(context.Background()); !strings.Contains(r.Err, "version 3") {
		t.Fatalf("Err = %q, want a named format failure", r.Err)
	}
}

func TestClaudeCodeCLI(t *testing.T) {
	app := t.TempDir()
	p := filepath.Join(app, "npm", "node_modules", "@anthropic-ai", "claude-code")
	os.MkdirAll(p, 0o700)
	os.WriteFile(filepath.Join(p, "package.json"), fixture(t, filepath.Join("claude", "package.json")), 0o600)
	r := ClaudeCodeCLI{AppData: app}.Read(context.Background())
	if r.Err != "" || r.Count != 1 || r.Items[0].Version != "2.1.263" {
		t.Fatalf("got %+v", r)
	}
	if r := (ClaudeCodeCLI{AppData: t.TempDir(), Home: t.TempDir()}).Read(context.Background()); r.Present {
		t.Fatalf("no CLI installed must be not_present, got %+v", r)
	}
}

// fakeClaude answers `claude.exe --version` with out and err, and records what it was asked to run.
type fakeClaude struct {
	out   string
	err   error
	exe   string
	args  []string
	calls int
}

func (f *fakeClaude) run(ctx context.Context, exe string, args ...string) ([]byte, error) {
	f.calls++
	f.exe, f.args = exe, args
	return []byte(f.out), f.err
}

// nativeHome makes a home folder (named PLANTED-user) holding .local\bin\claude.exe, where
// Claude Code's native installer puts it.
func nativeHome(t *testing.T) (home, exe string) {
	t.Helper()
	home = filepath.Join(t.TempDir(), "PLANTED-user")
	exe = filepath.Join(home, ".local", "bin", "claude.exe")
	if err := os.MkdirAll(filepath.Dir(exe), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return home, exe
}

// A native install is read by running claude.exe --version by absolute path, never a failure on
// every run (portability P03). The real output of a native claude.exe is NOT verified (no native
// install on the development PC): both "2.1.304 (Claude Code)" and a bare "2.1.304" are accepted.
func TestClaudeCodeNativeInstallIsRead(t *testing.T) {
	for _, out := range []string{"2.1.304 (Claude Code)\r\n", "2.1.304"} {
		home, exe := nativeHome(t)
		f := &fakeClaude{out: out}
		r := ClaudeCodeCLI{AppData: t.TempDir(), Home: home, Run: f.run}.Read(context.Background())
		if r.Err != "" || !r.Present || r.Count != 1 || len(r.Items) != 1 {
			t.Fatalf("output %q: got %+v", out, r)
		}
		it := r.Items[0]
		if it.Kind != KindClaudeCode || it.Name != "claude-code" || it.Version != "2.1.304" ||
			it.ID != "npm:@anthropic-ai/claude-code@2.1.304" || it.Source != "native" || flagged(it) {
			t.Fatalf("output %q: item = %+v", out, it)
		}
		if f.exe != exe || len(f.args) != 1 || f.args[0] != "--version" {
			t.Fatalf("ran %q %q, want %q --version", f.exe, f.args, exe)
		}
	}
}

func TestClaudeCodeNpmAndNative(t *testing.T) {
	app := t.TempDir()
	pj := filepath.Join(app, "npm", "node_modules", "@anthropic-ai", "claude-code", "package.json")
	os.MkdirAll(filepath.Dir(pj), 0o700)
	os.WriteFile(pj, fixture(t, filepath.Join("claude", "package.json")), 0o600)

	f := &fakeClaude{out: "9.9.9"}
	r := ClaudeCodeCLI{AppData: app, Home: t.TempDir(), Run: f.run}.Read(context.Background())
	if r.Err != "" || r.Count != 1 || r.Items[0].Version != "2.1.263" || r.Items[0].Source != pj || f.calls != 0 {
		t.Fatalf("npm only: got %+v, claude.exe run %d times", r, f.calls)
	}

	home, _ := nativeHome(t)
	f = &fakeClaude{out: "2.1.304 (Claude Code)"}
	r = ClaudeCodeCLI{AppData: app, Home: home, Run: f.run}.Read(context.Background())
	if r.Err != "" || r.Count != 2 || len(r.Items) != 2 {
		t.Fatalf("both installed: got %+v", r)
	}
	bySource := map[string]string{}
	for _, it := range r.Items {
		bySource[it.Source] = it.Version
	}
	if bySource[pj] != "2.1.263" || bySource["native"] != "2.1.304" {
		t.Fatalf("both installed: versions by source = %v", bySource)
	}
}

// A native install that cannot be read is a NAMED failure of a present reader, never a quiet
// not_present (final review 2026-10-14), and its error names no folder.
func TestClaudeCodeNativeFailuresAreNamed(t *testing.T) {
	home, exe := nativeHome(t)
	cases := []struct {
		name string
		f    *fakeClaude
		want string
	}{
		{"no version printed", &fakeClaude{out: "Claude Code\n"}, "claude.exe --version printed no version"},
		{"invisible character inside the number", &fakeClaude{out: "2.1." + zwsp + "304"}, "claude.exe --version printed no version"},
		{"exit code", &fakeClaude{err: errors.New("claude.exe exited with code 1")}, "claude.exe --version failed: claude.exe exited with code 1"},
		{"cannot start", &fakeClaude{err: &fs.PathError{Op: "fork/exec", Path: exe, Err: errors.New("Access is denied.")}},
			"claude.exe --version failed: Access is denied."},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := ClaudeCodeCLI{AppData: t.TempDir(), Home: home, Run: c.f.run}.Read(context.Background())
			if !r.Present || r.Err != c.want || r.Count != 0 || len(r.Items) != 0 {
				t.Fatalf("got %+v, want a present reader failing with %q", r, c.want)
			}
			if planted(r.Err) {
				t.Fatalf("Err names a folder: %q", r.Err)
			}
		})
	}
}
