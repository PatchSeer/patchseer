package runner

import (
	"testing"

	"github.com/patchseer/patchseer/internal/inventory"
)

// Final review I3 (milestone 3e, Question 57): the go env file named by GOENV is read through the
// guarded reader, so one on a share makes every Go module private. The path is the local NUL device:
// it starts with \\ (refused as a share), and if the guard were gone it would be read locally as an
// empty file, never opened on the network.
func TestDefaultReadersNeverReadGoEnvOnAShare(t *testing.T) {
	for _, k := range []string{"GOPRIVATE", "GONOPROXY", "GONOSUMDB", "GOSUMDB"} {
		t.Setenv(k, "")
	}
	t.Setenv("GOENV", `\\.\NUL`)
	for _, r := range DefaultReaders(setup(t), nil) {
		if l, ok := r.(inventory.Lockfiles); ok {
			if l.GoPrivate != "*" {
				t.Fatalf("GoPrivate %q, want everything private", l.GoPrivate)
			}
			return
		}
	}
	t.Fatal("no lockfiles reader")
}
