package inventory

import (
	"context"
	"regexp"
	"runtime/debug"
)

// KindGoStdlib is Go's standard library at one Go version: the scanner's own build
// (Extra["where"] "self") or a Go installed on this PC (Extra["where"] "installed", Extra["root"] its
// folder). OSV is asked about it as Go's "stdlib" package (self-check plan, to-do 2026-12-11: the
// scanner missed six standard-library holes in its own Go because nothing asked).
const KindGoStdlib Kind = "go_stdlib"

// selfSource is where the scanner's own items were read.
const selfSource = "the scanner's own build"

// goRelease is a Go release version as runtime.Version and Go's VERSION file write it: go1.N,
// go1.N.P, go1.NrcK or go1.NbetaK, optionally followed by a space and build details.
var goRelease = regexp.MustCompile(`^go1\.([0-9]+)(?:\.([0-9]+))?(?:(rc|beta)([0-9]+))?(?: |$)`)

// StdlibVersion turns a Go version string into the version OSV's Go records use: "go1.27.5" is
// "1.27.5", "go1.20" is "1.20.0", "go1.28rc1" is "1.28.0-rc.1" (the semver form govulncheck sends).
// A development build ("devel go1.28-abc") or anything else has no release version: false.
func StdlibVersion(s string) (string, bool) {
	m := goRelease.FindStringSubmatch(s)
	if m == nil {
		return "", false
	}
	v := "1." + m[1] + "."
	if m[2] != "" {
		v += m[2]
	} else {
		v += "0"
	}
	if m[3] != "" {
		v += "-" + m[3] + "." + m[4]
	}
	return v, true
}

// SelfBuild reads the scanner's own build: the Go it was built with, and the modules built into it
// (the main module, the scanner itself, is never listed). Both are public names (spec §2.3).
type SelfBuild struct {
	GoVersion func() string                   // runtime.Version
	BuildInfo func() (*debug.BuildInfo, bool) // debug.ReadBuildInfo
	// GoPrivate is GOPRIVATE, GONOPROXY and GONOSUMDB as the lockfiles reader gets them (GoPrivate).
	GoPrivate string
}

func (SelfBuild) Name() string { return "self_build" }

func (s SelfBuild) Read(ctx context.Context) Result {
	res := newResult("self_build")
	v, _ := StdlibVersion(s.GoVersion()) // no release version: sent as none (osv.Build: "no version")
	res.Items = append(res.Items, Item{Kind: KindGoStdlib, Name: "stdlib", Ecosystem: "Go", Version: v, Public: true,
		Source: selfSource, Extra: map[string]string{"where": "self", "reader": "self_build"}})
	bi, ok := s.BuildInfo()
	if !ok || bi == nil {
		res.Err = "the scanner's build information is missing, so its own modules were not read"
		res.Count = len(res.Items)
		return res
	}
	// The owner's own modules are private by the lockfiles reader's rule (spec §2.3, CLAUDE.md rule 3):
	// those under the main module's owner prefix, and those GOPRIVATE matches.
	var own []string
	if bi.Main.Path != "" {
		own = []string{ownerPrefix(bi.Main.Path)}
	}
	private := func(mod string) bool { return hasAnyPrefix(mod, own) || matchGoPrivate(s.GoPrivate, mod) }
	for _, d := range bi.Deps {
		m := d
		if d.Replace != nil {
			m = d.Replace
		}
		if m.Version == "" { // replaced by a folder on this PC: not a public module
			res.Skipped["local replacement"]++
			continue
		}
		name, r1 := cleanText(m.Path)
		ver, r2 := cleanText(m.Version)
		res.Items = append(res.Items, markHidden(Item{Kind: KindPackage, Name: name, Ecosystem: "Go", Version: ver,
			Public: !private(m.Path) && !private(d.Path), Source: selfSource, Extra: map[string]string{"reader": "self_build"}}, r1, r2))
	}
	res.Count = len(res.Items)
	return res
}
