package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/patchseer/patchseer/internal/delivery"
	"github.com/patchseer/patchseer/internal/paths"
	"github.com/patchseer/patchseer/internal/report"
	"github.com/patchseer/patchseer/internal/runner"
	"github.com/patchseer/patchseer/internal/settings"
)

// cmdReport rewrites report.html from the saved state and prints its path. It does not scan.
// --open starts the system opener on that file only. A missing scan still writes the page, which
// says so, and exits 3: a page that examined nothing is not a successful report.
func cmdReport(args []string, stdout, stderr io.Writer, open func(string) error) int {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	fs.SetOutput(stderr)
	openFlag := fs.Bool("open", false, "open the report in a browser")
	practice := fs.Bool("practice", false, "read the practice state")
	if err := fs.Parse(args); err != nil {
		return 3
	}
	if len(fs.Args()) != 0 {
		fmt.Fprintln(stderr, usage)
		return 3
	}
	p, err := paths.FromEnv(*practice)
	if err != nil {
		fmt.Fprintln(stderr, "could not run:", err)
		return 3
	}
	set, err := loadSettings(p)
	if err != nil {
		fmt.Fprintln(stderr, "settings.json invalid:", err)
		return 3
	}
	p = p.WithDigest(set.DigestFolder)
	path, in, err := writePage(p, time.Now(), "")
	if err != nil {
		fmt.Fprintln(stderr, notWritten(err))
		return 3
	}
	fmt.Fprintf(stdout, "report: %s\n", path)
	if *openFlag {
		opener := open
		if opener == nil {
			opener = openReport
		}
		if err := opener(path); err != nil {
			fmt.Fprintln(stderr, "could not open the report")
			return 3
		}
	}
	switch {
	case in.StatusMissing:
		fmt.Fprintln(stderr, "no scan recorded")
		return 3
	case in.StatusUnreadable:
		fmt.Fprintln(stderr, "the scan status could not be read")
		return 3
	}
	return 0
}

// writeSettingsMistake says on the page why no scan runs: with a mistake in settings.json every run ends
// before it looks at anything, and the page of the last good scan would stay as it was.
func writeSettingsMistake(p paths.Paths, mistake error, stderr io.Writer) {
	home, err := os.UserHomeDir()
	if err == nil {
		p = p.WithDigest(settings.DigestFolder(filepath.Join(p.Config, "settings.json"), home))
		_, _, err = writePage(p, time.Now(), mistake.Error())
	}
	if err != nil {
		fmt.Fprintln(stderr, notWritten(err))
	}
}

// notWritten says that there is no new page, and why when the user can do something about it.
func notWritten(err error) string {
	if errors.Is(err, delivery.ErrNotOurs) {
		return "report.html not written: the digest folder holds another file of that name, and PatchSeer leaves it alone. Move that file, or choose another digest_folder in settings.json."
	}
	return "report.html not written"
}

// writePage writes report.html from the saved state, and returns its path and what it was made of.
// problem is what is wrong with settings.json, when that is why no scan can run.
func writePage(p paths.Paths, now time.Time, problem string) (string, report.Input, error) {
	in := report.Load(p.State)
	in.LoadConfig(p.Config)
	in.Now = now
	in.Loc = time.Local
	in.Practice = p.Practice
	in.SettingsProblem = problem
	in.NextScan = runner.NextSlot(in.Now, in.Loc)
	path, err := report.Write(p.Digest, in)
	return path, in, err
}
