package inventory

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Question 14: pip applies an index option to the files a requirements file includes with -r, so
// one requirements*.txt naming a private index makes every requirements*.txt in its folder
// private. A sibling that cannot be read as a file counts as private too (fail closed).
func TestPrivateIndexInOneRequirementsFileMakesItsFolderPrivate(t *testing.T) {
	root := t.TempDir()
	write := func(body string, parts ...string) {
		p := filepath.Join(append([]string{root}, parts...)...)
		os.MkdirAll(filepath.Dir(p), 0o700)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// app: the including file names the private index; the file it includes holds the pins.
	write("--extra-index-url https://pkgs.corp.example/simple\n-r requirements-base.txt\n", "app", "requirements.txt")
	write("requests==2.32.3\n", "app", "requirements-base.txt")
	// tool: nothing in the folder names another index.
	write("flask==3.0.0\n", "tool", "requirements.txt")
	// locked: a requirements-dev.txt that cannot be read as a file (a junction, mklink /J needs no
	// admin rights). The walk never follows it; what it would say is never guessed public.
	write("httpx==0.27.0\n", "locked", "requirements.txt")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(root, "locked", "requirements-dev.txt"), t.TempDir()).CombinedOutput(); err != nil {
		t.Fatalf("could not create the junction (%v: %s): the unreadable-sibling case would not be exercised", err, out)
	}
	// long: a sibling with a line past the scanner's 64 KB limit cannot be read to its end.
	write("six==1.16.0\n", "long", "requirements.txt")
	write("# "+strings.Repeat("x", 70000)+"\n", "long", "requirements-gen.txt")
	r := Lockfiles{Roots: []string{root}}.Read(context.Background())
	m := byName(r.Items)
	if r.Err != "" || len(m) != 4 { // precondition: all four packages were read
		t.Fatalf("Err=%q items=%d, want requests, flask, httpx and six", r.Err, len(m))
	}
	if m["requests"].Public || !m["flask"].Public || m["httpx"].Public || m["six"].Public {
		t.Fatalf("Public: requests %v (want false), flask %v (want true), httpx %v (want false), six %v (want false)",
			m["requests"].Public, m["flask"].Public, m["httpx"].Public, m["six"].Public)
	}
}
