package inventory

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

// Milestone 3e, Task 13 (Question 57; 3d minor M2, 3a's mapped drive): a project folder named by
// ~/.claude.json on a mapped network drive is never opened, as a \\host one never was.
func TestMCPProjectOnAMappedDriveIsNotRead(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	mapped := filepath.Join(base, "mapped")
	proj := filepath.Join(mapped, "PLANTED-proj")
	writeJSON(t, filepath.Join(proj, ".mcp.json"), map[string]any{"mcpServers": map[string]any{
		"srv": map[string]any{"command": "npx", "args": []string{"-y", "@acme/a@1.0.0"}}}})
	writeJSON(t, filepath.Join(home, ".claude.json"), map[string]any{"projects": map[string]any{filepath.ToSlash(proj): map[string]any{}}})
	remote := func(p string) bool { return strings.HasPrefix(filepath.Clean(p), mapped) }
	r := MCPServers{Home: home, Remote: remote}.Read(context.Background())
	if r.Skipped["project folder on a network share not read"] != 1 || r.Unread != 1 || len(r.Items) != 0 {
		t.Fatalf("Skipped %v Unread %d items %d", r.Skipped, r.Unread, len(r.Items))
	}
}

// Milestone 3e, Task 13 (Question 57): npm's cache on a share (npm_config_cache) is never read; its
// unversioned npx servers go without a cached version, as they do with no cache.
func TestMCPNpxCacheOnAShareIsNotRead(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	writeJSON(t, filepath.Join(home, ".claude.json"), map[string]any{"mcpServers": map[string]any{
		"srv": map[string]any{"command": "npx", "args": []string{"-y", "@acme/a"}}}})
	cache := filepath.Join(base, "share", "npm-cache")
	remote := func(p string) bool { return strings.HasPrefix(filepath.Clean(p), filepath.Join(base, "share")) }
	r := MCPServers{Home: home, NpmCache: cache, Remote: remote}.Read(context.Background())
	if r.Skipped["npm cache on a network share (not read)"] != 1 || len(r.Items) != 1 || r.Items[0].Version != "" {
		t.Fatalf("Skipped %v items %+v", r.Skipped, r.Items)
	}
}
