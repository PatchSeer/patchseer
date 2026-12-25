package paths

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestResolveLayout(t *testing.T) {
	p, err := Resolve(`C:\L`, `C:\H`, false)
	if err != nil {
		t.Fatal(err)
	}
	want := Paths{Root: `C:\L\PatchSeer`, Config: `C:\L\PatchSeer\config`,
		State: `C:\L\PatchSeer\state`, Digest: `C:\H\security-digest`}
	if p != want {
		t.Fatalf("got %+v\nwant %+v", p, want)
	}
}

func TestResolvePracticeUsesSeparateStateAndDigest(t *testing.T) {
	p, _ := Resolve(`C:\L`, `C:\H`, true)
	if p.State != `C:\L\PatchSeer\practice\state` || p.Digest != `C:\L\PatchSeer\practice\digest` ||
		p.Config != `C:\L\PatchSeer\config` || !p.Practice {
		t.Fatalf("got %+v", p)
	}
}

// settings.json digest_folder (portability P11); a practice run keeps its own digest folder.
func TestWithDigestKeepsThePracticeFolder(t *testing.T) {
	real, _ := Resolve(`C:\L`, `C:\H`, false)
	if got := real.WithDigest(`D:\digests`); got.Digest != `D:\digests` || got.State != real.State || got.Config != real.Config {
		t.Fatalf("real: %+v", got)
	}
	prac, _ := Resolve(`C:\L`, `C:\H`, true)
	if got := prac.WithDigest(`D:\digests`); got != prac {
		t.Fatalf("practice must keep its own digest folder: %+v", got)
	}
}

func TestResolveRejectsRelativeOrEmpty(t *testing.T) {
	for _, la := range []string{"", `relative\x`} {
		if _, err := Resolve(la, `C:\H`, false); err == nil {
			t.Fatalf("LOCALAPPDATA %q accepted", la)
		}
	}
}

// The source history lives in state\sources\ (health.json, cache\*.body): a practice run that does
// not get it sees every source as due and never seen.
func TestPreparePracticeCopiesAndNeverTouchesReal(t *testing.T) {
	base := t.TempDir()
	real, _ := Resolve(base, base, false)
	prac, _ := Resolve(base, base, true)
	os.MkdirAll(filepath.Join(real.State, "sources", "cache"), 0o700)
	os.WriteFile(filepath.Join(real.State, "findings.json"), []byte(`{"x":1}`), 0o600)
	os.WriteFile(filepath.Join(real.State, "run.lock"), []byte("pid 1"), 0o600)
	os.WriteFile(filepath.Join(real.State, "sources", "health.json"), []byte(`{"kev":{}}`), 0o600)
	os.WriteFile(filepath.Join(real.State, "sources", "cache", "kev.body"), []byte("kev body"), 0o600)
	os.WriteFile(filepath.Join(real.State, "sources", "other.lock"), []byte("pid 2"), 0o600)
	if err := PreparePractice(real, prac); err != nil {
		t.Fatal(err)
	}
	for rel, want := range map[string]string{
		"findings.json":                               `{"x":1}`,
		filepath.Join("sources", "health.json"):       `{"kev":{}}`,
		filepath.Join("sources", "cache", "kev.body"): "kev body",
	} {
		b, err := os.ReadFile(filepath.Join(prac.State, rel))
		if err != nil || string(b) != want {
			t.Fatalf("practice copy of %s missing: %v %q", rel, err, b)
		}
	}
	for _, rel := range []string{"run.lock", filepath.Join("sources", "other.lock")} {
		if _, err := os.Stat(filepath.Join(prac.State, rel)); err == nil {
			t.Fatalf("the lock file %s must not be copied", rel)
		}
	}
	os.WriteFile(filepath.Join(prac.State, "findings.json"), []byte(`{"x":2}`), 0o600)
	os.WriteFile(filepath.Join(prac.State, "sources", "cache", "kev.body"), []byte("practice body"), 0o600)
	if b, _ := os.ReadFile(filepath.Join(real.State, "findings.json")); string(b) != `{"x":1}` {
		t.Fatal("writing practice state changed the real state")
	}
	if b, _ := os.ReadFile(filepath.Join(real.State, "sources", "cache", "kev.body")); string(b) != "kev body" {
		t.Fatal("writing a practice cached body changed the real one")
	}
}

// A link or junction under the real state is neither followed nor copied: a copied junction would
// send practice writes into the folder it points to. mklink /J needs no admin rights, so a failure
// to create one fails the test instead of skipping the check.
func TestPreparePracticeDoesNotFollowJunctions(t *testing.T) {
	base := t.TempDir()
	real, _ := Resolve(base, base, false)
	prac, _ := Resolve(base, base, true)
	outside := filepath.Join(base, "outside")
	os.MkdirAll(outside, 0o700)
	os.WriteFile(filepath.Join(outside, "elsewhere.json"), []byte("x"), 0o600)
	os.MkdirAll(real.State, 0o700)
	os.WriteFile(filepath.Join(real.State, "findings.json"), []byte("{}"), 0o600)
	link := filepath.Join(real.State, "linked")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, outside).CombinedOutput(); err != nil {
		t.Fatalf("could not create the junction (%v: %s)", err, out)
	}
	if err := PreparePractice(real, prac); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(prac.State, "findings.json")); err != nil {
		t.Fatalf("precondition: the plain file beside the junction must be copied: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(prac.State, "linked")); err == nil {
		t.Fatal("the junction was followed or copied into the practice state")
	}
}

func TestPreparePracticeRefusesANonPracticeTarget(t *testing.T) {
	base := t.TempDir()
	real, _ := Resolve(base, base, false)
	if err := PreparePractice(real, real); err == nil {
		t.Fatal("PreparePractice must refuse to wipe the real state")
	}
}
