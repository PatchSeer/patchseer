package inventory

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRequirementsIncludesPrivate(t *testing.T) {
	type tree map[string]string
	cases := []struct {
		name string
		t    tree
		want bool
	}{
		{"include in another folder names an index", tree{"app/requirements.txt": "-r ../shared/base.in\n", "shared/base.in": "--extra-index-url https://corp.example/simple\n"}, true},
		{"long form with =", tree{"app/requirements.txt": "--requirement=../shared/base.txt\n", "shared/base.txt": "-i https://corp.example/simple\n"}, true},
		{"abbreviated long form", tree{"app/requirements.txt": "--requir ../shared/base.txt\n", "shared/base.txt": "--find-links ./w\n"}, true},
		{"constraint file", tree{"app/requirements.txt": "-c ../c.txt\n", "c.txt": "--trusted-host corp.example\n"}, true},
		{"chain of three", tree{"app/requirements.txt": "-r a.in\n", "app/a.in": "-r b.in\n", "app/b.in": "--no-index\n"}, true},
		{"include by URL", tree{"app/requirements.txt": "-r https://example.com/reqs.txt\n"}, true},
		{"missing include", tree{"app/requirements.txt": "-r gone.txt\n"}, true},
		{"cycle without an index", tree{"app/requirements.txt": "-r a.in\n", "app/a.in": "-r requirements.txt\nflask==3.0.0\n"}, false},
		{"public include", tree{"app/requirements.txt": "-r base.in\n", "app/base.in": "flask==3.0.0\n"}, false},
	}
	for _, c := range cases {
		root := t.TempDir()
		for rel, body := range c.t {
			p := filepath.Join(root, filepath.FromSlash(rel))
			os.MkdirAll(filepath.Dir(p), 0o700)
			os.WriteFile(p, []byte(body), 0o600)
		}
		if got := requirementsIncludesPrivate(filepath.Join(root, "app", "requirements.txt"), os.ReadFile); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// r0 includes r1 ... r5 includes r6, and r6 is an ordinary public file: only the depth limit can make
// this private.
func TestRequirementsIncludesStopAtDepthFive(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 6; i++ {
		os.WriteFile(filepath.Join(root, "r"+string(rune('0'+i))+".txt"), []byte("-r r"+string(rune('1'+i))+".txt\n"), 0o600)
	}
	os.WriteFile(filepath.Join(root, "r6.txt"), []byte("flask==3.0.0\n"), 0o600)
	if !requirementsIncludesPrivate(filepath.Join(root, "r0.txt"), os.ReadFile) {
		t.Fatal("an include chain deeper than 5 must count as private (never followed for ever, never guessed public)")
	}
}
