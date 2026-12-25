package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/patchseer/patchseer/internal/legacy"
	"github.com/patchseer/patchseer/internal/records"
)

// installOffer is the question a double-click asks: replace the installed program when this file is another
// copy (the way a friend updates), its scheduled task there or not; install when there is no program, or
// when the installed copy itself has lost its task; and "" (show the commands) when all is in place.
// version is how the installed program is asked for its own.
func installOffer(env installEnv, installed bool, version func(exe string) string, running string) string {
	exe := filepath.Join(env.localAppData, legacy.NewFolder, "bin", "patchseer.exe")
	self, err := env.executable()
	if _, missing := os.Lstat(exe); missing == nil && err == nil && !sameProgram(self, exe) {
		return updateQuestion(version(exe), running)
	}
	if !installed {
		return installQuestion
	}
	return ""
}

// sameProgram: one file, even when its path is written two ways.
func sameProgram(a, b string) bool {
	if strings.EqualFold(filepath.Clean(a), filepath.Clean(b)) {
		return true
	}
	fa, errA := os.Stat(a)
	fb, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(fa, fb)
}

// updateQuestion names both versions. It says which is newer only when both are published versions.
func updateQuestion(have, this string) string {
	cmp, known := records.CompareReleases(this, have)
	switch {
	case !known:
		if have == "" {
			have = "version unknown"
		}
		return fmt.Sprintf("PatchSeer is already installed (%s). Replace it with this file (%s)? (y/n) ", have, this)
	case cmp < 0:
		return fmt.Sprintf("This file is OLDER than what is installed: it is %s, and PatchSeer %s is installed. Go back to the older one? (y/n) ", this, have)
	case cmp == 0:
		return fmt.Sprintf("PatchSeer %s is already installed, and this file is the same version. Install it again? (y/n) ", have)
	}
	return fmt.Sprintf("PatchSeer %s is installed. Replace it with this file, %s? (y/n) ", have, this)
}

// installedVersion asks the installed program itself: status.json names the version of the last scan
// that finished, which is an older one when an update's first scan was closed too early. "" = unknown.
func installedVersion(exe string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, exe, "version").Output()
	if err != nil {
		return ""
	}
	return versionSaid(string(out))
}

var versionWords = regexp.MustCompile(`^patchseer ([0-9A-Za-z][0-9A-Za-z._-]{0,63})\r?\n?$`)

// versionSaid is the version in what `patchseer version` prints; any other output is unknown.
func versionSaid(out string) string {
	if m := versionWords.FindStringSubmatch(out); m != nil {
		return m[1]
	}
	return ""
}
