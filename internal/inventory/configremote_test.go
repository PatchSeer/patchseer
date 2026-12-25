package inventory

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Final review I3 (milestone 3e, Question 57): a path found in an environment variable or a
// configuration file is never opened on a network share; the readers already treat a file that
// exists but cannot be read as private. Each test maps a drive letter that is not present on this
// PC, so a read that slipped past the guard would fail at once on a missing drive, never reach a share.

func missingDriveLetter(t *testing.T) string {
	t.Helper()
	for c := 'Z'; c >= 'D'; c-- {
		if _, err := os.Stat(string(c) + `:\`); err != nil {
			return string(c)
		}
	}
	t.Fatal("every drive letter from D to Z exists here: no missing drive to test with")
	return ""
}

// mapDrive makes letter read as a mapped network drive for this test only.
func mapDrive(t *testing.T, letter string) {
	t.Helper()
	old := driveTypeOf
	driveTypeOf = func(root string) uint32 {
		if strings.EqualFold(root, letter+`:\`) {
			return driveRemote
		}
		return old(root)
	}
	t.Cleanup(func() { driveTypeOf = old })
}

func TestRealMachineNeverReadsAShare(t *testing.T) {
	z := missingDriveLetter(t)
	mapDrive(t, z)
	if _, err := RealMachine().ReadFile(z + `:\npm\etc\npmrc`); !errors.Is(err, errRemote) {
		t.Fatalf("a file on a mapped drive: %v", err)
	}
	p := filepath.Join(t.TempDir(), "npmrc")
	os.WriteFile(p, []byte("ok"), 0o600)
	if b, err := RealMachine().ReadFile(p); err != nil || string(b) != "ok" {
		t.Fatalf("a local file: %q %v", b, err)
	}
}

func TestLauncherConfigOnAShareIsPrivate(t *testing.T) {
	z := missingDriveLetter(t)
	mapDrive(t, z)
	env := map[string]string{"PIP_CONFIG_FILE": z + `:\pip.ini`, "UV_CONFIG_FILE": z + `:\uv.toml`, "npm_config_userconfig": z + `:\.npmrc`}
	var opened []string
	spy := func(p string) ([]byte, error) { opened = append(opened, p); return []byte{}, nil } // an empty, public config
	m := Machine{
		Getenv:   func(k string) string { return env[k] },
		Environ:  func() []string { return []string{"npm_config_userconfig=" + env["npm_config_userconfig"]} },
		ReadFile: readLocal(spy),
		LookPath: func(string) (string, error) { return "", errors.New("not installed") },
	}
	if lc := ReadLauncherConfig(m); !lc.Pip || !lc.Uv || !lc.Npm.All {
		t.Fatalf("pip %v uv %v npm %v", lc.Pip, lc.Uv, lc.Npm.All)
	}
	for _, p := range opened {
		if strings.HasPrefix(strings.ToUpper(p), z+":") {
			t.Fatalf("opened %s", p)
		}
	}
}

func TestGoEnvOnAShareMakesEveryModulePrivate(t *testing.T) {
	z := missingDriveLetter(t)
	mapDrive(t, z)
	getenv := func(k string) string {
		if k == "GOENV" {
			return z + `:\go\env`
		}
		return ""
	}
	if got := GoPrivate(getenv, readLocal(func(string) ([]byte, error) { return []byte{}, nil })); got != "*" {
		t.Fatalf("GOPRIVATE %q, want everything private", got)
	}
}

func TestUnpackedExtensionOnAShareIsNotRead(t *testing.T) {
	z := missingDriveLetter(t)
	mapDrive(t, z)
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "Default"), 0o700)
	prefs := `{"extensions":{"settings":{"cccccccccccccccccccccccccccccccc":{"location":4,"path":"` + z + `:\\dev\\my-ext"}}}}`
	os.WriteFile(filepath.Join(dir, "Default", "Secure Preferences"), []byte(prefs), 0o600)
	res := Browser{ReaderName: "chrome", UserDataDir: dir, Channel: "stable"}.Read(context.Background())
	if res.Err != "" || len(res.Items) != 1 || res.Skipped["unpacked extension on a network share (manifest not read)"] != 1 {
		t.Fatalf("Err %q items %d Skipped %v", res.Err, len(res.Items), res.Skipped)
	}
}

func TestRequirementsIncludeOnAMappedDriveIsNeverOpened(t *testing.T) {
	z := missingDriveLetter(t)
	mapDrive(t, z)
	var opened []string
	spy := func(p string) ([]byte, error) {
		opened = append(opened, p)
		if strings.HasSuffix(p, "requirements.txt") {
			return []byte("-r " + z + `:\shared\base.txt` + "\n"), nil
		}
		return []byte{}, nil
	}
	if !requirementsIncludesPrivate("C:/proj/requirements.txt", spy) || len(opened) != 1 {
		t.Fatalf("opened %v", opened)
	}
}
