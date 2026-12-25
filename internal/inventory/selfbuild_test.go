package inventory

import (
	"context"
	"runtime/debug"
	"testing"
)

// Self-check plan, Task 1 (to-do 2026-12-11): the Go version a build reports becomes the version OSV
// is asked about for Go's standard library, in OSV's own form, and never the raw string.
func TestStdlibVersion(t *testing.T) {
	for _, c := range []struct {
		in, want string
		ok       bool
	}{
		{"go1.27.5", "1.27.5", true},
		{"go1.27.5 X:boringcrypto", "1.27.5", true},
		{"go1.28rc1", "1.28.0-rc.1", true}, // Ruling: OSV's Go records use semver (1.28.0-rc.1), as govulncheck sends
		{"go1.28beta2", "1.28.0-beta.2", true},
		{"go1.20", "1.20.0", true},
		{"devel go1.28-abc123 Tue Nov 3", "", false},
		{"", "", false},
		{"go2", "", false},
		{"go1.27.5\x00", "", false},
	} {
		got, ok := StdlibVersion(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("StdlibVersion(%q) = %q, %v; want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func fakeBuild(deps ...*debug.Module) func() (*debug.BuildInfo, bool) {
	return func() (*debug.BuildInfo, bool) {
		return &debug.BuildInfo{GoVersion: "go1.27.4", Main: debug.Module{Path: "example.com/scanner", Version: "(devel)"}, Deps: deps}, true
	}
}

func TestSelfBuildItems(t *testing.T) {
	r := SelfBuild{GoVersion: func() string { return "go1.27.4" },
		BuildInfo: fakeBuild(&debug.Module{Path: "golang.org/x/sys", Version: "v0.48.0"})}
	if r.Name() != "self_build" {
		t.Fatalf("Name() = %q", r.Name())
	}
	res := r.Read(context.Background())
	if res.Err != "" {
		t.Fatalf("Err = %q", res.Err)
	}
	if len(res.Items) != 2 || res.Count != 2 {
		t.Fatalf("items %+v (count %d), want the stdlib and one module", res.Items, res.Count)
	}
	std, mod := res.Items[0], res.Items[1]
	if std.Kind != KindGoStdlib || std.Name != "stdlib" || std.Ecosystem != "Go" || std.Version != "1.27.4" ||
		std.Extra["where"] != "self" || !std.Public {
		t.Errorf("stdlib item %+v", std)
	}
	if mod.Kind != KindPackage || mod.Ecosystem != "Go" || mod.Name != "golang.org/x/sys" || mod.Version != "v0.48.0" ||
		!mod.Public || mod.Source != "the scanner's own build" {
		t.Errorf("module item %+v", mod)
	}
	for _, it := range res.Items {
		if it.Extra["reader"] != "self_build" {
			t.Errorf("%s: Extra[reader] = %q, want self_build (findings name the reader that found it)", it.Name, it.Extra["reader"])
		}
		if it.Name == "example.com/scanner" {
			t.Errorf("the scanner's own main module is listed: its name is never sent")
		}
	}
}

// A replaced module is the replacement; a local-folder replacement (no version) is a folder on
// this PC, not a public module, so it is not listed.
func TestSelfBuildReplacedModules(t *testing.T) {
	r := SelfBuild{GoVersion: func() string { return "go1.27.5" }, BuildInfo: fakeBuild(
		&debug.Module{Path: "golang.org/x/sys", Version: "v0.40.0", Replace: &debug.Module{Path: "golang.org/x/sys", Version: "v0.48.0"}},
		&debug.Module{Path: "example.com/lib", Version: "v1.0.0", Replace: &debug.Module{Path: `..\lib`}},
	)}
	res := r.Read(context.Background())
	if len(res.Items) != 2 || res.Items[1].Version != "v0.48.0" {
		t.Fatalf("items %+v, want the stdlib and x/sys at the replacement's v0.48.0", res.Items)
	}
	if res.Skipped["local replacement"] != 1 {
		t.Errorf("Skipped %v, want one local replacement", res.Skipped)
	}
}

// A development build has no release version: the stdlib item has none, so OSV is not asked with a
// raw string (osv.Build counts it as "no version").
func TestSelfBuildDevelVersionIsNoVersion(t *testing.T) {
	r := SelfBuild{GoVersion: func() string { return "devel go1.28-abc123" }, BuildInfo: fakeBuild()}
	res := r.Read(context.Background())
	if len(res.Items) != 1 || res.Items[0].Version != "" {
		t.Fatalf("items %+v, want one stdlib item without a version", res.Items)
	}
}

// Rule 7: a reader that examines nothing is not ok.
func TestSelfBuildNoInfoFails(t *testing.T) {
	r := SelfBuild{GoVersion: func() string { return "go1.27.5" }, BuildInfo: func() (*debug.BuildInfo, bool) { return nil, false }}
	res := r.Read(context.Background())
	if res.Err == "" {
		t.Fatalf("no build information read as ok: %+v", res)
	}
}

// Final review, Important 1 (CLAUDE.md rule 3): a module of the scanner owner's own (the main module's
// owner prefix, as the lockfiles reader decides it) or one GOPRIVATE matches is listed private, so
// osv.Build never sends its path, whether required directly or as a replacement.
func TestSelfBuildOwnModulesArePrivate(t *testing.T) {
	r := SelfBuild{GoVersion: func() string { return "go1.27.5" }, GoPrivate: "corp.example.com", BuildInfo: fakeBuild(
		&debug.Module{Path: "golang.org/x/sys", Version: "v0.40.0", Replace: &debug.Module{Path: "example.com/scanner/sys-fork", Version: "v0.0.1"}},
		&debug.Module{Path: "example.com/scanner/lib", Version: "v1.0.0"},
		&debug.Module{Path: "corp.example.com/tool", Version: "v2.0.0"},
		&debug.Module{Path: "golang.org/x/text", Version: "v0.3.0"},
	)}
	public := map[string]bool{}
	for _, it := range r.Read(context.Background()).Items {
		if it.Kind == KindPackage {
			public[it.Name] = it.Public
		}
	}
	want := map[string]bool{"example.com/scanner/sys-fork": false, "example.com/scanner/lib": false,
		"corp.example.com/tool": false, "golang.org/x/text": true}
	for name, pub := range want {
		if got, ok := public[name]; !ok || got != pub {
			t.Errorf("%s: listed %v, public %v; want public %v", name, ok, got, pub)
		}
	}
}
