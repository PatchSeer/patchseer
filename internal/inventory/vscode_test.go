package inventory

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// Milestone 3d (deviation 11): VS Code Insiders keeps its own extension list.
func TestVSCodeReadsInsidersToo(t *testing.T) {
	list := func(home, folder string) {
		d := filepath.Join(home, folder, "extensions")
		os.MkdirAll(d, 0o700)
		os.WriteFile(filepath.Join(d, "extensions.json"), fixture(t, filepath.Join("vscode", "extensions.json")), 0o600)
	}
	both := t.TempDir()
	list(both, ".vscode")
	list(both, ".vscode-insiders")
	r := VSCode{Home: both}.Read(context.Background())
	if r.Err != "" || !r.Present || r.Count != 2 || r.Units != 2 || len(r.Items) != 2 {
		t.Fatalf("both: %+v", r)
	}
	channels := map[string]int{}
	for _, it := range r.Items {
		channels[it.Extra["channel"]]++
	}
	if channels["stable"] != 1 || channels["insiders"] != 1 {
		t.Fatalf("channels %v", channels)
	}
	insiders := t.TempDir()
	list(insiders, ".vscode-insiders")
	if r := (VSCode{Home: insiders}).Read(context.Background()); r.Err != "" || !r.Present || r.Count != 1 || r.Items[0].Extra["channel"] != "insiders" {
		t.Fatalf("insiders only: %+v", r)
	}
	if r := (VSCode{Home: t.TempDir()}).Read(context.Background()); r.Present || r.Err != "" {
		t.Fatalf("neither: %+v", r)
	}
}
