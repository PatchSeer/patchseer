package match

import (
	"strings"

	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/osv"
	"github.com/patchseer/patchseer/internal/translate"
)

// itemKey names an installed item without its version, as findings key it. Packages, MCP servers
// and Claude Code use osv.ItemKey, so a CVE found by OSV and by GitHub for the same item merges into
// one record.
func itemKey(it inventory.Item) string {
	switch it.Kind {
	case inventory.KindProgram:
		return "program:" + translate.Key(it.Name, it.Publisher)
	case inventory.KindWingetPackage:
		return "winget:" + strings.ToLower(it.ID)
	case inventory.KindStoreApp:
		return "store:" + strings.ToLower(it.ID)
	case inventory.KindPackage, inventory.KindMCPServer, inventory.KindClaudeCode, inventory.KindGoStdlib:
		return osv.ItemKey(it)
	case inventory.KindComponent:
		return "component:" + strings.ToLower(it.ID)
	}
	return string(it.Kind) + ":" + strings.ToLower(it.Name)
}

// readerOf is the inventory reader that found an item.
func readerOf(it inventory.Item) string {
	switch it.Kind {
	case inventory.KindProgram:
		return "programs"
	case inventory.KindWingetPackage:
		return "winget"
	case inventory.KindStoreApp:
		return "store_apps"
	case inventory.KindGoStdlib:
		return it.Extra["reader"] // self_build or go_install
	case inventory.KindPackage:
		if it.Extra["reader"] == "self_build" { // a module built into the scanner (self-check plan)
			return "self_build"
		}
		if it.Extra["env"] != "" { // a Python environment's package (milestone 3d)
			return "python_envs"
		}
		if it.Extra["mcp_extra"] == "1" { // a uvx --with package (milestone 3d)
			return "mcp_servers"
		}
		return "lockfiles"
	case inventory.KindComponent:
		return it.Extra["reader"]
	case inventory.KindClaudeCode:
		return "claude_code"
	case inventory.KindMCPServer:
		return "mcp_servers"
	case inventory.KindVSCodeExt:
		return "vscode"
	}
	return string(it.Kind)
}
