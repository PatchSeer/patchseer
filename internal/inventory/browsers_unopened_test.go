package inventory

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A browser that is installed and was never opened has a user-data folder and no profile. That is not a
// failed reader: it failed every scan and hid every update command on such a PC (found 2026-12-24).
func TestBrowserNeverOpenedIsNotAFailure(t *testing.T) {
	for name, build := range map[string]func(t *testing.T, ud string){
		"empty folder":              func(t *testing.T, ud string) {},
		"only the browser's own":    func(t *testing.T, ud string) { mk(t, ud, "Crashpad/settings.dat"); mk(t, ud, "Local State") },
		"a profile folder, no file": func(t *testing.T, ud string) { os.MkdirAll(filepath.Join(ud, "Default"), 0o700) },
		"only the built-in profiles": func(t *testing.T, ud string) {
			mk(t, ud, "System Profile/Preferences")
			mk(t, ud, "System Profile/Secure Preferences")
			mk(t, ud, "Guest Profile/Preferences")
		},
	} {
		t.Run(name, func(t *testing.T) {
			ud := t.TempDir()
			build(t, ud)
			r := Browser{ReaderName: "chrome", UserDataDir: ud}.Read(context.Background())
			v, floors := Evaluate(r, Floors{}, nil, time.Now())
			if r.Err != "" || v.Status != "not_present" || len(floors) != 0 {
				t.Fatalf("Err=%q verdict=%+v floors=%v", r.Err, v, floors)
			}
			if v.Skipped["no_profile_yet"] != 1 { // said, so it does not read as "not installed"
				t.Fatalf("the status does not say why: %+v", v)
			}
		})
	}
}

// not_present clears the browser's open findings, so any sign of a profile that was not read stays a failure.
func TestBrowserProfileNotReadStaysAFailure(t *testing.T) {
	for name, build := range map[string]func(t *testing.T, ud string){
		"opened, its extension list gone":     func(t *testing.T, ud string) { mk(t, ud, "Default/Preferences") },
		"a profile under an unknown name":     func(t *testing.T, ud string) { mk(t, ud, "Person 1/Secure Preferences") },
		"an unknown name, only Preferences":   func(t *testing.T, ud string) { mk(t, ud, "Person 1/Preferences") },
		"a profile beside the built-in ones":  func(t *testing.T, ud string) { mk(t, ud, "System Profile/Preferences"); mk(t, ud, "Work/Preferences") },
		"a preference file that is a folder":  func(t *testing.T, ud string) { os.MkdirAll(filepath.Join(ud, "Person 1", "Preferences"), 0o700) },
		"the profile folder is a linked path": func(t *testing.T, ud string) { link(t, ud, "Default") },
		"a profile Windows does not let us see": func(t *testing.T, ud string) {
			mk(t, ud, "Person 1/Preferences")
			denyAll(t, filepath.Join(ud, "Person 1"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			ud := t.TempDir()
			build(t, ud)
			r := Browser{ReaderName: "chrome", UserDataDir: ud}.Read(context.Background())
			if v, _ := Evaluate(r, Floors{}, nil, time.Now()); v.Status != "failed" {
				t.Fatalf("a profile that was not read must fail: %+v", v)
			}
		})
	}
}

func mk(t *testing.T, ud, rel string) {
	t.Helper()
	p := filepath.Join(ud, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// link makes ud\name a junction to a folder outside it (mklink /J needs no admin rights).
func link(t *testing.T, ud, name string) {
	t.Helper()
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(ud, name), t.TempDir()).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, out)
	}
}

// denyAll denies everyone everything in dir until the test ends (no admin rights needed: the folder is ours),
// and checks that it worked, so the case cannot pass because nothing was locked.
func denyAll(t *testing.T, dir string) {
	t.Helper()
	icacls := func(args ...string) {
		if out, err := exec.Command("icacls", append([]string{dir}, args...)...).CombinedOutput(); err != nil {
			t.Errorf("icacls %s: %v %s", strings.Join(args, " "), err, out)
		}
	}
	icacls("/deny", "*S-1-1-0:(OI)(CI)(F)")
	t.Cleanup(func() { icacls("/remove:d", "*S-1-1-0", "/T") })
	if _, err := os.Lstat(filepath.Join(dir, "Preferences")); !os.IsPermission(err) {
		if os.Getenv("CI") != "" { // a build computer that cannot lock a folder must not fail a release
			t.Skipf("the folder is not locked: %v", err)
		}
		t.Fatalf("the folder is not locked: %v", err)
	}
}
