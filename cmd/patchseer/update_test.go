package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The question names both versions, and says first when the file is the older one: a browser saves a
// second download as "patchseer (1).exe", so the old file is still there to be double-clicked.
func TestUpdateQuestion(t *testing.T) {
	for _, c := range []struct{ have, this, want string }{
		{"v0.1.0", "v0.2.0", "PatchSeer v0.1.0 is installed. Replace it with this file, v0.2.0? (y/n) "},
		{"v0.9.0", "v0.10.0", "PatchSeer v0.9.0 is installed. Replace it with this file, v0.10.0? (y/n) "},
		{"v0.2.0", "v0.1.0", "This file is OLDER than what is installed: it is v0.1.0, and PatchSeer v0.2.0 is installed. Go back to the older one? (y/n) "},
		{"v0.2.0", "v0.2.0", "PatchSeer v0.2.0 is already installed, and this file is the same version. Install it again? (y/n) "},
		{"182d15be03f3", "v0.2.0", "PatchSeer is already installed (182d15be03f3). Replace it with this file (v0.2.0)? (y/n) "},
		{"v0.2.0", "182d15be03f3-dirty", "PatchSeer is already installed (v0.2.0). Replace it with this file (182d15be03f3-dirty)? (y/n) "},
		{"", "v0.2.0", "PatchSeer is already installed (version unknown). Replace it with this file (v0.2.0)? (y/n) "},
	} {
		if got := updateQuestion(c.have, c.this); got != c.want {
			t.Errorf("%q, %q:\n got %q\nwant %q", c.have, c.this, got, c.want)
		}
	}
}

func TestInstalledVersionFromItsOwnWords(t *testing.T) {
	for out, want := range map[string]string{
		"patchseer v0.1.0\n": "v0.1.0", "patchseer v0.1.0\r\n": "v0.1.0", "patchseer 182d15be03f3-dirty\n": "182d15be03f3-dirty",
		"": "", "patchseer \n": "", "v0.1.0\n": "", "patchseer v0.1.0\nPLANTED\n": "", "patchseer \x1b[31mv9.9.9\n": "",
		"patchseer v0.1.0 PLANTED\n": "", "patchseer " + strings.Repeat("9", 65): "",
	} {
		if got := versionSaid(out); got != want {
			t.Errorf("%q: %q, want %q", out, got, want)
		}
	}
}

// offerFor is a double-click of f's downloaded file, on an account where PatchSeer is installed or not.
func offerFor(f *fakeInstall, installed bool, have, this string) string {
	return installOffer(f.env, installed, func(exe string) string {
		if exe != f.exe() {
			return "asked the wrong file: " + exe
		}
		return have
	}, this)
}

func plantInstalled(t *testing.T, f *fakeInstall) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(f.exe()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.exe(), []byte("program v1"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestInstallOffer(t *testing.T) {
	f := newFakeInstall(t)
	if got := offerFor(f, false, "", "v0.2.0"); got != installQuestion {
		t.Errorf("nothing installed: %q", got)
	}
	plantInstalled(t, f)
	if got := offerFor(f, true, "v0.1.0", "v0.2.0"); got != updateQuestion("v0.1.0", "v0.2.0") {
		t.Errorf("a newer download: %q", got)
	}
	// The installed copy itself, however its path is written, shows the commands as before.
	for _, self := range []string{f.exe(), strings.ToUpper(f.exe()), filepath.Dir(f.exe()) + `\..\bin\patchseer.exe`} {
		f.env.executable = func() (string, error) { return self, nil }
		if got := offerFor(f, true, "v0.1.0", "v0.1.0"); got != "" {
			t.Errorf("%s offered: %q", self, got)
		}
	}
	link := filepath.Join(t.TempDir(), "same.exe")
	if err := os.Link(f.exe(), link); err == nil {
		f.env.executable = func() (string, error) { return link, nil }
		if got := offerFor(f, true, "v0.1.0", "v0.1.0"); got != "" {
			t.Errorf("the same file under another name offered: %q", got)
		}
	}
	f.env.executable = func() (string, error) { return "", errors.New("planted") }
	if got := offerFor(f, true, "v0.1.0", "v0.1.0"); got != "" {
		t.Errorf("own path unknown: %q", got)
	}
}

func TestDoubleClickOfADownloadUpdates(t *testing.T) {
	for _, c := range []struct {
		answer, program string
		steps           int
	}{{"y\n", "program v2", 5}, {"n\n", "program v1", 0}, {"\n", "program v1", 0}} {
		f := newFakeInstall(t)
		plantInstalled(t, f)
		os.MkdirAll(filepath.Dir(f.settingsPath()), 0o700)
		const mine = `{"schema":"patchseer-settings@2","scheduled_window":"visible"}`
		os.WriteFile(f.settingsPath(), []byte(mine), 0o600)
		in := strings.NewReader(c.answer)
		var out, errb bytes.Buffer
		code := cmdNoArgs(in, &out, &errb, func() bool { return true },
			func() string { return offerFor(f, true, "v0.1.0", "v0.2.0") },
			func(q string) int { f.env.question = q; return cmdInstall(in, &out, &errb, f.env) })
		if n := strings.Count(out.String(), "(y/n)"); n != 1 || !strings.HasPrefix(out.String(), "PatchSeer v0.1.0 is installed. Replace it with this file, v0.2.0? (y/n) ") {
			t.Errorf("answer %q: asked %d times: %q", c.answer, n, out.String())
		}
		if b, _ := os.ReadFile(f.exe()); string(b) != c.program {
			t.Errorf("answer %q: installed is %q, want %q", c.answer, b, c.program)
		}
		if b, _ := os.ReadFile(f.settingsPath()); string(b) != mine {
			t.Errorf("answer %q: settings changed to %q", c.answer, b)
		}
		if len(f.steps) != c.steps || (code == 0) != (c.steps > 0) || strings.Contains(out.String(), "usage:") ||
			!strings.HasSuffix(out.String(), "Press Enter to close.\n") {
			t.Errorf("answer %q: exit %d, steps %v, stdout %q, stderr %q", c.answer, code, f.steps, out.String(), errb.String())
		}
	}
}

// The installed program is asked for its version, as a real program with a real answer.
func TestInstalledVersionAsksTheProgram(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the program")
	}
	exe := filepath.Join(t.TempDir(), "patchseer.exe")
	if out, err := exec.Command("go", "build", "-ldflags=-X main.version=v0.7.3", "-o", exe, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if got := installedVersion(exe); got != "v0.7.3" {
		t.Errorf("%q, want v0.7.3", got)
	}
	if got := installedVersion(filepath.Join(t.TempDir(), "none.exe")); got != "" {
		t.Errorf("a missing program said %q", got)
	}
}

// A program whose scheduled task is gone is still there: an older download must not replace it unsaid.
func TestOfferNamesTheInstalledProgramWithoutItsTask(t *testing.T) {
	f := newFakeInstall(t)
	plantInstalled(t, f)
	if got := offerFor(f, false, "v0.3.0", "v0.1.0"); got != updateQuestion("v0.3.0", "v0.1.0") {
		t.Errorf("an older download: %q", got)
	}
	f.env.executable = func() (string, error) { return f.exe(), nil }
	if got := offerFor(f, false, "v0.3.0", "v0.3.0"); got != installQuestion {
		t.Errorf("the installed copy itself, to repair the task: %q", got)
	}
	f.env.executable = func() (string, error) { return "", errors.New("planted") }
	if got := offerFor(f, false, "v0.3.0", "v0.3.0"); got != installQuestion {
		t.Errorf("own path unknown: %q", got)
	}
}

// When the task cannot be registered the program is already copied, so the message must not say that
// PatchSeer is not installed, and must say what someone who double-clicks can do.
func TestAFailedUpdateSaysWhatIsTrue(t *testing.T) {
	for name, fail := range map[string]func(*fakeInstall){
		"task":        func(f *fakeInstall) { f.env.registerTask = func([]byte) error { return errors.New("planted") } },
		"security ID": func(f *fakeInstall) { f.env.sid = func() (string, error) { return "", errors.New("planted") } },
	} {
		f := newFakeInstall(t)
		plantInstalled(t, f)
		fail(f)
		code, _, errs := f.run("y\n")
		if code != 1 || strings.Contains(errs, "not installed") || !strings.Contains(errs, "PatchSeer's scheduled scans may not run. To try again, double-click this file again, or run install.") {
			t.Errorf("%s: exit %d, %q", name, code, errs)
		}
	}
}
