package inventory

import (
	"encoding/json"
	"strings"
	"testing"
)

func mcpItems(t *testing.T, doc string) []Item {
	t.Helper()
	items, _, _, err := parseMCPFile([]byte(doc), ".claude.json")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return items
}

func server(command string, args []string, env map[string]string) string {
	cfg := map[string]any{"command": command, "args": args}
	if env != nil {
		cfg["env"] = env
	}
	b, _ := json.Marshal(map[string]any{"mcpServers": map[string]any{"s": cfg}})
	return string(b)
}

// Question 23 (a): a registry or index key in a server's env makes its package unknown and private.
func TestMCPEnvRegistryKeyMakesServerPrivate(t *testing.T) {
	keys := []string{"NPM_CONFIG_REGISTRY", "npm_config_registry", "npm_config_@acme:registry", "NPM_CONFIG_USERCONFIG",
		"npm-config-globalconfig", "NPM_CONFIG_PREFIX", "BUN_CONFIG_REGISTRY", "UV_INDEX_URL", "UV_DEFAULT_INDEX", "uv_index",
		"UV_EXTRA_INDEX_URL", "UV_FIND_LINKS", "UV_NO_INDEX", "UV_CONFIG_FILE", "UV_INSECURE_HOST", "PIP_INDEX_URL",
		"PIP_EXTRA_INDEX_URL", "PIP_FIND_LINKS", "PIP_TRUSTED_HOST", "PIP_NO_INDEX", "PIP_CONFIG_FILE"}
	launchers := map[string][]string{"npx": {"-y", "lodash-mcp@1.0.0"}, "uvx": {"mcp-tool==1.0.0"}, "pipx": {"run", "mcp-tool==1.0.0"},
		"cmd": {"/c", "npx", "-y", "lodash-mcp@1.0.0"}} // the env applies to what cmd runs
	for _, k := range keys {
		for cmd, args := range launchers {
			it := mcpItems(t, server(cmd, args, map[string]string{k: "https://corp.example/simple"}))[0]
			if it.ID != "unknown" || it.Public {
				t.Errorf("%s with env %s: id %q public %v, want unknown and private", cmd, k, it.ID, it.Public)
			}
		}
	}
}

// Rejected option (b): any env block made the server private. An ordinary key does not.
func TestMCPEnvOtherKeysKeepTheServerPublic(t *testing.T) {
	it := mcpItems(t, server("npx", []string{"-y", "lodash-mcp@1.0.0"}, map[string]string{"GITHUB_TOKEN": "x", "LOG_LEVEL": "debug"}))[0]
	if it.ID != "lodash-mcp@1.0.0" || !it.Public {
		t.Fatalf("id %q public %v", it.ID, it.Public)
	}
}

// Spec §4.3: env values are never kept. The value must appear nowhere in what the reader returns.
func TestMCPEnvValuesNeverKept(t *testing.T) {
	items := mcpItems(t, server("npx", []string{"-y", "x@1.0.0"}, map[string]string{"API_KEY": "s3cr3t-value-77", "NPM_CONFIG_REGISTRY": "https://tok-88@corp.example/"}))
	b, _ := json.Marshal(items)
	for _, secret := range []string{"s3cr3t-value-77", "tok-88", "corp.example", "API_KEY"} {
		if strings.Contains(string(b), secret) {
			t.Fatalf("%q kept in %s", secret, b)
		}
	}
}

func TestMCPEnvNotAnObjectFailsTheFile(t *testing.T) {
	if _, _, _, err := parseMCPFile([]byte(`{"mcpServers":{"s":{"command":"npx","args":["x"],"env":"NPM_CONFIG_REGISTRY=x"}}}`), ".claude.json"); err == nil {
		t.Fatal("an env that is not an object must fail the file (it is not Claude Code's format)")
	}
}

// to-do (3a final review): pipx run <pkg> took "run" as the package; uvx --with took the extra.
func TestMCPPipxRunAndUvxWith(t *testing.T) {
	cases := []struct {
		cmd  string
		args []string
		id   string
		pub  bool
	}{
		{"pipx", []string{"run", "black==24.1.0"}, "black==24.1.0", true},
		{"pipx", []string{"run", "--spec", "black==24.1.0", "black"}, "black==24.1.0", true},
		{"pipx", []string{"black"}, "unknown", false},
		{"pipx", []string{"install", "black"}, "unknown", false},
		{"uvx", []string{"--with", "rich", "mcp-server-x@1.0.0"}, "mcp-server-x@1.0.0", true},
		{"uvx", []string{"--with=rich", "mcp-server-x@1.0.0"}, "mcp-server-x@1.0.0", true},
	}
	for _, c := range cases {
		it := mcpItems(t, server(c.cmd, c.args, nil))[0]
		if it.ID != c.id || it.Public != c.pub {
			t.Errorf("%s %v: id %q public %v, want %q %v", c.cmd, c.args, it.ID, it.Public, c.id, c.pub)
		}
	}
}

func TestMCPPackageEcosystemNameVersion(t *testing.T) {
	cases := []struct {
		cmd            string
		args           []string
		eco, name, ver string
	}{
		{"npx", []string{"-y", "@scope/srv@1.2.3"}, "npm", "@scope/srv", "1.2.3"},
		{"npx", []string{"-y", "srv"}, "npm", "srv", ""},
		{"npx", []string{"-y", "srv@latest"}, "npm", "srv", ""},
		{"npx", []string{"-y", "srv@^1.2.0"}, "npm", "srv", ""},
		{"bunx", []string{"srv@2.0.0"}, "npm", "srv", "2.0.0"},
		{"uvx", []string{"srv==1.0"}, "PyPI", "srv", "1.0"},
		{"uvx", []string{"srv@1.0.4"}, "PyPI", "srv", "1.0.4"},
		{"node", []string{"server.js"}, "", "", ""},
	}
	for _, c := range cases {
		it := mcpItems(t, server(c.cmd, c.args, nil))[0]
		if it.Ecosystem != c.eco || it.Extra["package"] != c.name || it.Version != c.ver {
			t.Errorf("%s %v: got %q %q %q, want %q %q %q", c.cmd, c.args, it.Ecosystem, it.Extra["package"], it.Version, c.eco, c.name, c.ver)
		}
	}
}
