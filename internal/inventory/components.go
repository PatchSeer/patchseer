package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// DockerEngine reads the engine bundled with Docker Desktop (spec §4.1 as amended for milestone
// 3d): resources\componentsVersion.json names engineVersion beside the app's own version (probe
// 2026-10-23: 29.9.2 inside 4.96.2), so moby's advisories are compared with the engine, not the
// app. The CLI's version is a separate key and is never read. Nothing is run.
type DockerEngine struct {
	LocalAppData string // the per-user install: <LocalAppData>\Programs\DockerDesktop
	ProgramFiles string // the machine-wide install: <ProgramFiles>\Docker\Docker
}

func (DockerEngine) Name() string { return "docker_engine" }

const maxComponentsFile = 64 << 10

var engineVersion = regexp.MustCompile(`^[0-9]+(\.[0-9]+)+`)

func (d DockerEngine) Read(ctx context.Context) Result {
	res := newResult("docker_engine")
	var roots []string
	if d.LocalAppData != "" {
		roots = append(roots, filepath.Join(d.LocalAppData, "Programs", "DockerDesktop"))
	}
	if d.ProgramFiles != "" {
		roots = append(roots, filepath.Join(d.ProgramFiles, "Docker", "Docker"))
	}
	// The first root holding componentsVersion.json is read: a per-user folder left behind beside a
	// machine-wide install is passed over (final review M6). A root without the file, and none with
	// it, is a failure; no root at all is not_present.
	root, found := "", false
	for _, r := range roots {
		if fi, err := os.Stat(r); err != nil || !fi.IsDir() {
			continue
		}
		found = true
		if _, err := os.Lstat(filepath.Join(r, "resources", "componentsVersion.json")); !errors.Is(err, fs.ErrNotExist) {
			root = r
			break
		}
	}
	if !found {
		res.Present = false
		return res
	}
	if root == "" {
		res.Err = `Docker Desktop is installed but resources\componentsVersion.json is missing`
		return res
	}
	p := filepath.Join(root, "resources", "componentsVersion.json")
	fi, err := os.Stat(p)
	if err != nil {
		res.Err = "componentsVersion.json unreadable: " + osCause(err).Error()
		return res
	}
	if fi.Size() > maxComponentsFile {
		res.Err = "componentsVersion.json is over 64 KB"
		return res
	}
	b, err := os.ReadFile(p)
	if err != nil {
		res.Err = "componentsVersion.json unreadable: " + osCause(err).Error()
		return res
	}
	var doc struct {
		EngineVersion string `json:"engineVersion"`
		AppVersion    string `json:"appVersion"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		res.Err = decodeError("componentsVersion.json", err)
		return res
	}
	v := strings.TrimPrefix(strings.TrimSpace(doc.EngineVersion), "v")
	if !engineVersion.MatchString(v) {
		res.Err = "componentsVersion.json has no engine version"
		return res
	}
	ver, r1 := cleanText(v)
	app, r2 := cleanText(doc.AppVersion)
	src, r3 := cleanText(root)
	res.Count = 1
	res.Items = []Item{markHidden(Item{Kind: KindComponent, Name: "docker-engine", ID: "docker-engine", Version: ver, Source: src,
		Extra: map[string]string{"host": "docker desktop", "app_version": app, "reader": "docker_engine"}}, r1, r2, r3)}
	return res
}
