package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/patchseer/patchseer/internal/legacy"
	"github.com/patchseer/patchseer/internal/paths"
	"github.com/patchseer/patchseer/internal/settings"
	"github.com/patchseer/patchseer/internal/textsafe"
)

// installEnv is everything install reads or changes outside its own files, so a test fakes each.
type installEnv struct {
	interactive           func() bool
	executable            func() (string, error)
	localAppData, appData string
	home                  string
	copyFile              func(src, dst string) error
	sid                   func() (string, error)
	registerTask          func(xml []byte) error
	registerPopups        func() error
	lockFree              func(root string, stderr io.Writer) int
	runFirstScan          func(exe string) int
	openReport            func(path string) error
	now                   func() time.Time
	question              string // asked before anything changes; "" = installQuestion
}

// realInstallEnv is install's outside world: this account's folders, schtasks.exe and the
// installed program's own first scan.
func realInstallEnv() installEnv {
	home, _ := os.UserHomeDir()
	return installEnv{
		interactive:    isInteractive,
		executable:     os.Executable,
		localAppData:   os.Getenv("LOCALAPPDATA"),
		appData:        os.Getenv("APPDATA"),
		home:           home,
		copyFile:       copyProgram,
		sid:            currentUserSID,
		registerTask:   registerTask,
		registerPopups: registerPopups,
		lockFree:       lockFree,
		runFirstScan:   runInstalled,
		openReport:     openReport,
		now:            time.Now,
	}
}

// runInstalled runs the installed program's first scan in this console and gives its exit code.
func runInstalled(exe string) int {
	cmd := exec.Command(exe, "run")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode()
	}
	if err != nil {
		return 3
	}
	return 0
}

// installQuestion is asked by install, and so by a double-click with nothing installed (design §3.5);
// a double-clicked newer file asks updateQuestion instead.
const installQuestion = "Install PatchSeer for this account? (y/n) "

// tryAgain ends an install that stopped at the scheduled task: the program is already copied by then, and
// after an update the old task is usually still there.
const tryAgain = "PatchSeer's scheduled scans may not run. To try again, double-click this file again, or run install."

// newSettings is the settings.json a new install writes (installer milestone, call 2).
const newSettings = "{\n  \"schema\": \"" + settings.Schema + "\",\n  \"scheduled_window\": \"" + settings.WindowHidden + "\"\n}\n"

// startMenuFile is the Start menu entry, under %APPDATA% (installer milestone, call 3).
var startMenuFile = filepath.Join("Microsoft", "Windows", "Start Menu", "Programs", "PatchSeer report.url")

// cmdInstall installs PatchSeer for this account, when a person runs it in a console and answers
// y (sharing design §3.5, hard rule 2's amendment): it copies the program to
// %LOCALAPPDATA%\PatchSeer\bin, writes settings.json only when there is none, registers the
// PatchSeer task and its pop-ups, writes the one Start menu file, runs the first scan and opens the report. No admin
// rights, this account only. Every check comes before the question and nothing is changed by a
// refusal; a task that cannot be registered stops the install before the Start menu file.
func cmdInstall(stdin io.Reader, stdout, stderr io.Writer, env installEnv) int {
	if !env.interactive() {
		fmt.Fprintln(stderr, "install must be run in a console window: it asks you to answer y")
		return 2
	}
	for _, d := range []string{env.localAppData, env.appData, env.home} {
		if d == "" || !filepath.IsAbs(d) {
			fmt.Fprintln(stderr, "could not install: LOCALAPPDATA, APPDATA or the home folder is not an absolute path")
			return 1
		}
	}
	root := filepath.Join(env.localAppData, legacy.NewFolder)
	bin := filepath.Join(root, "bin")
	exe := filepath.Join(bin, "patchseer.exe")
	exeShown := `%LOCALAPPDATA%\` + legacy.NewFolder + `\bin\patchseer.exe`
	settingsPath := filepath.Join(root, "config", "settings.json")
	settingsShown := `%LOCALAPPDATA%\` + legacy.NewFolder + `\config\settings.json`

	if _, err := os.Lstat(filepath.Join(env.localAppData, legacy.Folder)); err == nil {
		fmt.Fprintf(stderr, "%%LOCALAPPDATA%%\\%s is still there, from before the rename: run patchseer migrate first. Nothing was changed\n", legacy.Folder)
		return 1
	}
	for _, d := range []string{root, bin, filepath.Dir(settingsPath)} {
		if err := plainDirOrAbsent(d); err != nil {
			fmt.Fprintf(stderr, "could not install: %v. Nothing was changed\n", err)
			return 1
		}
	}
	src, err := env.executable()
	if err != nil {
		fmt.Fprintln(stderr, "could not install: this program's own path is unknown. Nothing was changed")
		return 1
	}
	sameFile := strings.EqualFold(filepath.Clean(src), filepath.Clean(exe))
	s, found, err := settings.Load(settingsPath)
	var set settings.Resolved
	if err == nil {
		set, err = s.Resolve(env.home, settings.IsDir)
	}
	if err != nil {
		fmt.Fprintf(stderr, "settings.json invalid: %v. Nothing was changed: fix %s first\n", err, settingsShown)
		return 1
	}
	if code := env.lockFree(root, stderr); code != 0 {
		return code
	}

	question := env.question
	if question == "" {
		question = installQuestion
	}
	fmt.Fprint(stdout, question)
	line, _ := bufio.NewReader(io.LimitReader(stdin, 64)).ReadString('\n')
	if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
		fmt.Fprintln(stdout, "Nothing changed.")
		return 1
	}
	// Again just before the program file is replaced: the question may have waited a long time.
	if code := env.lockFree(root, stderr); code != 0 {
		return code
	}

	if err := os.MkdirAll(bin, 0o700); err != nil {
		fmt.Fprintln(stderr, "could not install: could not create the program folder:", err)
		return 1
	}
	if sameFile {
		fmt.Fprintf(stdout, "This is already the installed copy, %s: not copied.\n", exeShown)
	} else {
		if err := env.copyFile(src, exe); err != nil {
			fmt.Fprintln(stderr, "could not install: could not copy the program:", err)
			return 1
		}
		fmt.Fprintf(stdout, "Copied the program to %s.\n", exeShown)
	}

	if found {
		fmt.Fprintf(stdout, "Kept %s as it is.\n", settingsShown)
	} else {
		if err := writeNewFile(settingsPath, []byte(newSettings)); err != nil {
			fmt.Fprintln(stderr, "could not install: could not write settings.json:", err)
			return 1
		}
		fmt.Fprintf(stdout, "Wrote %s: scheduled scans run with no window.\n", settingsShown)
	}

	id, err := env.sid()
	if err != nil {
		fmt.Fprintln(stderr, "could not register the scheduled task: this account's security ID is unknown. "+tryAgain)
		return 1
	}
	def, err := taskXML(exe, id, set.WindowHidden, env.now())
	if err == nil {
		err = env.registerTask(def)
	}
	if err != nil {
		fmt.Fprintf(stderr, "could not register the scheduled task %s: %v. %s\n", taskName, err, tryAgain)
		return 1
	}
	fmt.Fprintf(stdout, "Registered the scheduled task %s: a scan at 01:00, 07:00, 13:00 and 19:00.\n", taskName)

	// Pop-ups that cannot be set up do not cost the install: the report says they are missing.
	if err := env.registerPopups(); err != nil {
		fmt.Fprintf(stdout, "Pop-ups could not be set up: %v. Everything else works; to try again, run install again.\n", err)
	} else {
		fmt.Fprintln(stdout, popupsSetUp(set))
	}

	p, err := paths.Resolve(env.localAppData, env.home, false)
	if err != nil {
		fmt.Fprintln(stderr, "could not install:", err)
		return 1
	}
	p = p.WithDigest(set.DigestFolder)
	page := filepath.Join(p.Digest, "report.html")
	if err := writeShortcut(filepath.Join(env.appData, startMenuFile), page); err != nil {
		fmt.Fprintln(stderr, "could not add PatchSeer report to the Start menu:", err)
		return 1
	}
	fmt.Fprintln(stdout, `Added "PatchSeer report" to the Start menu.`)

	fmt.Fprintln(stdout, "Running the first scan (up to 10 minutes on a new PC; keep this window open)...")
	if code := env.runFirstScan(exe); code != 0 {
		fmt.Fprintf(stdout, "The first scan did not finish cleanly (exit %d); the scheduled task tries again at the next slot.\n", code)
	}
	if err := env.openReport(page); err != nil {
		fmt.Fprintln(stdout, `Could not open the report: open "PatchSeer report" from the Start menu.`)
	} else {
		fmt.Fprintln(stdout, "Opened the report.")
	}
	fmt.Fprintf(stdout, "PatchSeer is installed. To remove it, in PowerShell: %s uninstall\n", paths.ExeCommand)
	return 0
}

// plainDirOrAbsent refuses a path that exists as anything but a plain folder: a link or junction
// in place of one of PatchSeer's folders would send its files elsewhere.
func plainDirOrAbsent(path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("%s is not a plain folder", filepath.Base(path))
	}
	return nil
}

// shortcutText is the Start menu file: an internet shortcut to the report page as a file URL, with
// Windows line ends, in UTF-16 with a byte order mark. Letters outside ASCII are written as they are:
// percent-encoded, Windows decodes them in its old code page and looks for a folder that does not exist
// (live test, 2026-12-14: an accented folder). Only the characters a URL gives a meaning are encoded.
func shortcutText(page string) []byte {
	u := strings.NewReplacer("%", "%25", "#", "%23", " ", "%20").Replace(filepath.ToSlash(page))
	b := []byte{0xFF, 0xFE}
	for _, c := range utf16.Encode([]rune("[InternetShortcut]\r\nURL=file:///" + u + "\r\n")) {
		b = append(b, byte(c), byte(c>>8))
	}
	return b
}

// writeShortcut writes the Start menu file by replacing it whole, so a link in its place is
// replaced, never written through.
func writeShortcut(path, page string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return replaceFile(path, shortcutText(page))
}

// writeNewFile creates path; an existing file is never overwritten.
func writeNewFile(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	return f.Close()
}

// replaceFile writes b to a new file beside path and renames it over path: what was at path, a
// file or a link, is replaced, and its target is never written.
func replaceFile(path string, b []byte) error {
	tmp := fmt.Sprintf("%s.new-%d", path, os.Getpid())
	if err := writeNewFile(tmp, b); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// copyProgram copies the program file to dst the same way: a new file beside it, renamed over it.
func copyProgram(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return replaceFile(dst, b)
}

// schtasksError is a failed schtasks.exe call as an error that says why in schtasks' own words:
// its output on one line, cleaned like all outside text (hard rule 6) and cut to 300 bytes.
func schtasksError(code int, out []byte) error {
	text, _ := textsafe.Clean(strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\t' {
			return ' '
		}
		return r
	}, string(out)))
	text = strings.Join(strings.Fields(text), " ")
	if len(text) > 300 {
		cut := 300
		for cut > 0 && !utf8.RuneStart(text[cut]) {
			cut--
		}
		text = text[:cut] + "..."
	}
	if text == "" {
		return fmt.Errorf("schtasks.exe exited %d", code)
	}
	return fmt.Errorf("schtasks.exe exited %d: %s", code, text)
}

// popupsSetUp says which pop-ups will come, by this person's own settings.
func popupsSetUp(set settings.Resolved) string {
	var on []string
	if set.PopupUrgent {
		on = append(on, "one when something you have needs action now")
	}
	if set.PopupWeekly {
		on = append(on, "at most one a week when there is something to fix")
	}
	if set.PopupNewVersion {
		on = append(on, "one when a newer PatchSeer is out")
	}
	if len(on) == 0 {
		return "Set up pop-ups, which are turned off in settings.json."
	}
	if n := len(on) - 1; n > 0 {
		on[n] = "and " + on[n]
	}
	return "Set up pop-ups: " + strings.Join(on, "; ") + "."
}
