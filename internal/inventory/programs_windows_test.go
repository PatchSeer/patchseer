//go:build windows

package inventory

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/windows/registry"
)

func TestBrowsersLive(t *testing.T) {
	for _, r := range BrowserReaders(os.Getenv("LOCALAPPDATA")) {
		res := r.Read(context.Background())
		// Installed and never opened (GitHub's test PC): not present, or an error; never "read, 0 found".
		if used, _ := filepath.Glob(filepath.Join(r.(Browser).UserDataDir, "*", "Secure Preferences")); res.Present && len(used) == 0 {
			if res.Err == "" {
				t.Errorf("%s: no profile to read, and no error", r.Name())
			}
			continue
		}
		if res.Present && (res.Err != "" || res.Count == 0) {
			t.Errorf("%s: Count=%d Err=%q", r.Name(), res.Count, res.Err)
		}
		t.Logf("%s: present=%v count=%d items=%d skipped=%v", r.Name(), res.Present, res.Count, len(res.Items), res.Skipped)
	}
}

func TestRegistryProgramsLive(t *testing.T) {
	r := RegistryPrograms{}.Read(context.Background())
	if r.Err != "" || r.Count < 10 || len(r.Items) < 10 {
		t.Fatalf("Err=%q Count=%d Items=%d", r.Err, r.Count, len(r.Items))
	}
}

func TestWindowsBuildLive(t *testing.T) {
	r := WindowsBuild{}.Read(context.Background())
	if r.Err != "" || r.Count != 1 || !strings.Contains(r.Items[0].Version, ".") {
		t.Fatalf("got %+v", r)
	}
	x := r.Items[0].Extra
	switch x["arch"] { // IsWow64Process2 exists on every Windows Go supports here
	case "x64", "arm64", "x86":
	default:
		t.Errorf("arch = %q, want x64, arm64 or x86", x["arch"])
	}
	switch x["family"] {
	case "windows10", "windows11", "server":
	default:
		t.Errorf("family = %q, want windows10, windows11 or server", x["family"])
	}
	if x["installation_type"] == "" {
		t.Error("installation_type is empty: InstallationType was not read")
	}
}

// The machine-wide Uninstall key is read in both registry views by access flag, which holds on
// any build (portability P21); a literal WOW6432Node path is redirected for a 32-bit build. The
// views really differ: reading the same view twice would hide every 32-bit program.
func TestUninstallKeysUseRegistryViews(t *testing.T) {
	names := map[string][]string{}
	for _, uk := range uninstallKeys {
		if uk.root != registry.LOCAL_MACHINE {
			continue
		}
		k, err := uk.open()
		if err != nil {
			t.Fatalf("%s: %v", uk.label, err)
		}
		n, err := k.ReadSubKeyNames(-1)
		k.Close()
		if err != nil {
			t.Fatalf("%s: %v", uk.label, err)
		}
		slices.Sort(n)
		names[uk.label] = n
	}
	t.Logf("HKLM: %d entries, HKLM32: %d entries", len(names["HKLM"]), len(names["HKLM32"]))
	if len(names["HKLM"]) == 0 || len(names["HKLM32"]) == 0 {
		t.Skip("a registry view is empty on this PC: the two cannot be told apart")
	}
	if slices.Equal(names["HKLM"], names["HKLM32"]) {
		t.Fatal("HKLM and HKLM32 list the same entries: one registry view is read twice")
	}
}
