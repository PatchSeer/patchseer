package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/patchseer/patchseer/internal/inventory"
)

// Milestone 3d: Python environment packages reach osv.Build, so the preview lists them before the
// first real run (deviation 22).
func TestOSVPreviewReadsPythonEnvironments(t *testing.T) {
	if !previewReaders["python_envs"] {
		t.Fatalf("previewReaders %v lacks python_envs: its packages would be sent without being previewed", previewReaders)
	}
}

// Self-check plan (to-do 2026-12-11): the scanner's own Go and modules are sent, so they are previewed.
func TestOSVPreviewReadsSelfBuild(t *testing.T) {
	for _, want := range []string{"self_build", "go_install"} {
		if !previewReaders[want] {
			t.Errorf("previewReaders %v lacks %s: its items would be sent without being previewed", previewReaders, want)
		}
	}
}

func TestOSVPreviewPrintsWhatWouldBeSentAndSendsNothing(t *testing.T) {
	var out bytes.Buffer
	osvPreview([]inventory.Item{
		{Kind: inventory.KindPackage, Ecosystem: "npm", Name: "lodash", Version: "4.17.20", Public: true},
		{Kind: inventory.KindPackage, Ecosystem: "npm", Name: "my-own-app", Version: "1.0.0", Public: false},
		{Kind: inventory.KindMCPServer, Name: "fs", Ecosystem: "npm", Public: true, Extra: map[string]string{"package": "srv"}},
	}, &out)
	got := out.String()
	for _, want := range []string{"osv-preview: 2 queries would be sent to api.osv.dev; nothing is sent now",
		"  npm  lodash  4.17.20", "  npm  srv  (any version)", "not sent: private 1, no version 0, not a registry name 0, ecosystem not checked 0"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "check:") {
		t.Fatal("the user is asked to look for what the readers now find themselves")
	}
	if strings.Contains(got, "my-own-app") {
		t.Fatal("a private package is never even printed as if it were sent")
	}
}
