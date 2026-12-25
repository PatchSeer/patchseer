package paths

import "testing"

// Sharing design §3.8: the data folder is %LOCALAPPDATA%\PatchSeer.
func TestResolveRootIsPatchSeer(t *testing.T) {
	p, err := Resolve(`C:\L`, `C:\H`, false)
	if err != nil {
		t.Fatal(err)
	}
	if p.Root != `C:\L\PatchSeer` {
		t.Errorf("Root %q, want C:\\L\\PatchSeer", p.Root)
	}
	q, err := Resolve(`C:\L`, `C:\H`, true)
	if err != nil {
		t.Fatal(err)
	}
	if q.State != `C:\L\PatchSeer\practice\state` {
		t.Errorf("practice State %q, want C:\\L\\PatchSeer\\practice\\state", q.State)
	}
}
