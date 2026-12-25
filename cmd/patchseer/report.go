package main

import (
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/patchseer/patchseer/internal/paths"
	"github.com/patchseer/patchseer/internal/report"
	"github.com/patchseer/patchseer/internal/runner"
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
	path, in, err := writePage(p, time.Now())
	if err != nil {
		fmt.Fprintln(stderr, "report.html not written")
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

// writePage writes report.html from the saved state, and returns its path and what it was made of.
func writePage(p paths.Paths, now time.Time) (string, report.Input, error) {
	in := report.Load(p.State)
	in.WingetIDs = report.WingetIDs(p.Config)
	in.UpdateURLs = report.UpdateURLs(p.Config)
	in.Now = now
	in.Loc = time.Local
	in.Practice = p.Practice
	in.NextScan = runner.NextSlot(in.Now, in.Loc)
	path, err := report.Write(p.Digest, in)
	return path, in, err
}
