package inventory

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func dockerRoot(t *testing.T, root string, body []byte) {
	t.Helper()
	os.MkdirAll(filepath.Join(root, "resources"), 0o700)
	if body != nil {
		os.WriteFile(filepath.Join(root, "resources", "componentsVersion.json"), body, 0o600)
	}
}

func TestDockerEngineReadsEngineNotCLI(t *testing.T) { // Review Focus 2
	pf := t.TempDir()
	dockerRoot(t, filepath.Join(pf, "Docker", "Docker"), []byte(`{"appVersion":"4.40.0","dockerCLIVersion":"28.0.4","engineVersion":"v28.0.1"}`))
	res := DockerEngine{LocalAppData: t.TempDir(), ProgramFiles: pf}.Read(context.Background()) // the machine-wide root
	if res.Err != "" || len(res.Items) != 1 || res.Items[0].Version != "28.0.1" {
		t.Fatalf("%+v", res)
	}
}

func TestDockerEngineMissingFileIsAFailureNotAbsence(t *testing.T) {
	local := t.TempDir()
	dockerRoot(t, filepath.Join(local, "Programs", "DockerDesktop"), nil)
	res := DockerEngine{LocalAppData: local}.Read(context.Background())
	if !res.Present || !strings.Contains(res.Err, "componentsVersion.json") {
		t.Fatalf("%+v", res)
	}
	dockerRoot(t, filepath.Join(local, "Programs", "DockerDesktop"), []byte(`{"appVersion":"4.40.0"}`))
	if res := (DockerEngine{LocalAppData: local}).Read(context.Background()); !strings.Contains(res.Err, "no engine version") {
		t.Fatalf("%+v", res)
	}
}

// Global Constraints: componentsVersion.json is refused over 64 KB (counted, never guessed).
func TestDockerEngineRefusesALargeFile(t *testing.T) {
	local := t.TempDir()
	body := `{"engineVersion":"29.9.2","pad":"` + strings.Repeat("x", 64<<10) + `"}`
	dockerRoot(t, filepath.Join(local, "Programs", "DockerDesktop"), []byte(body))
	if res := (DockerEngine{LocalAppData: local}).Read(context.Background()); res.Err != "componentsVersion.json is over 64 KB" || len(res.Items) != 0 {
		t.Fatalf("%+v", res)
	}
}

// Final review M6 (graded Important): a per-user folder left behind beside a machine-wide install
// is passed over; only when no root has the file is it a failure.
func TestDockerEngineLeftoverRootFallsThrough(t *testing.T) {
	local, pf := t.TempDir(), t.TempDir()
	dockerRoot(t, filepath.Join(local, "Programs", "DockerDesktop"), nil) // leftover: no componentsVersion.json
	dockerRoot(t, filepath.Join(pf, "Docker", "Docker"), []byte(`{"appVersion":"4.96.2","engineVersion":"29.9.2"}`))
	res := DockerEngine{LocalAppData: local, ProgramFiles: pf}.Read(context.Background())
	if res.Err != "" || len(res.Items) != 1 || res.Items[0].Version != "29.9.2" {
		t.Fatalf("%+v", res)
	}
}

func TestDockerEngineAbsentIsNotPresent(t *testing.T) {
	res := DockerEngine{LocalAppData: t.TempDir(), ProgramFiles: t.TempDir()}.Read(context.Background())
	if res.Present || res.Err != "" {
		t.Fatalf("%+v", res)
	}
}

// The public twin of TestDockerEngineReadsTheBundledEngineVersion (which reads a captured file and
// runs only with the realdata tag): the same reader on a made-up components file of the same shape.
func TestDockerEngineReadsASyntheticComponentsFile(t *testing.T) {
	b, err := os.ReadFile("testdata/docker-componentsVersion.json")
	if err != nil {
		t.Fatal(err)
	}
	local := t.TempDir()
	dockerRoot(t, filepath.Join(local, "Programs", "DockerDesktop"), b)
	res := DockerEngine{LocalAppData: local, ProgramFiles: filepath.Join(t.TempDir(), "pf")}.Read(context.Background())
	if res.Err != "" || !res.Present || res.Count != 1 || len(res.Items) != 1 {
		t.Fatalf("%+v", res)
	}
	it := res.Items[0]
	if it.Kind != KindComponent || it.Name != "docker-engine" || it.Version != "1.2.3" || it.Extra["app_version"] != "9.8.7" || it.Extra["reader"] != "docker_engine" {
		t.Fatalf("%+v", it)
	}
}
