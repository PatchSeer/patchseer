package match

import (
	"testing"

	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/translate"
)

func TestItemKeyAndReaderOf(t *testing.T) {
	for _, c := range []struct {
		it          inventory.Item
		key, reader string
	}{
		{inventory.Item{Kind: inventory.KindProgram, Name: "Git", Publisher: "The Git Development Community"},
			"program:" + translate.Key("Git", "The Git Development Community"), "programs"},
		{inventory.Item{Kind: inventory.KindWingetPackage, Name: "Git.Git", ID: "Git.Git"}, "winget:git.git", "winget"},
		{inventory.Item{Kind: inventory.KindStoreApp, ID: "PythonSoftwareFoundation.Python.3.14"}, "store:pythonsoftwarefoundation.python.3.14", "store_apps"},
		{inventory.Item{Kind: inventory.KindPackage, Ecosystem: "npm", Name: "lodash"}, "pkg:npm:lodash", "lockfiles"},
		{inventory.Item{Kind: inventory.KindClaudeCode, Name: "claude-code"}, "claude_code", "claude_code"},
		{inventory.Item{Kind: inventory.KindMCPServer, Name: "fs"}, "mcp:fs", "mcp_servers"},
		// milestone 3d: a bundled component names its reader; a Python environment's package is the
		// python_envs reader's (its soundness, not the lockfiles reader's, decides resolution)
		{inventory.Item{Kind: inventory.KindComponent, Name: "docker-engine", ID: "Docker-Engine", Extra: map[string]string{"reader": "docker_engine"}},
			"component:docker-engine", "docker_engine"},
		{inventory.Item{Kind: inventory.KindPackage, Ecosystem: "PyPI", Name: "certifi", Extra: map[string]string{"env": "venv"}}, "pkg:PyPI:certifi", "python_envs"},
		// a uvx --with extra is the MCP reader's (its soundness decides resolution)
		{inventory.Item{Kind: inventory.KindPackage, Ecosystem: "PyPI", Name: "requests", Extra: map[string]string{"mcp_extra": "1"}}, "pkg:PyPI:requests", "mcp_servers"},
	} {
		if k, r := itemKey(c.it), readerOf(c.it); k != c.key || r != c.reader {
			t.Errorf("%s: key %q reader %q; want %q %q", c.it.Kind, k, r, c.key, c.reader)
		}
	}
}
