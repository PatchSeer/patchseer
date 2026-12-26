package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/patchseer/patchseer/internal/delivery"
	"github.com/patchseer/patchseer/internal/legacy"
	"github.com/patchseer/patchseer/internal/settings"
)

// uninstallEnv is everything uninstall reads or changes outside the files it removes, so a test
// fakes each.
type uninstallEnv struct {
	interactive           func() bool
	executable            func() (string, error)
	localAppData, appData string
	home                  string
	taskExists            func(name string) (bool, error)
	deleteTask            func() error
	removePopups          func() (bool, error)
	lockFree              func(root string, stderr io.Writer) int
	// selfDelete removes file, then each of dirs (each only if empty), a few seconds after this
	// program has exited: Windows does not let a running program delete its own file.
	selfDelete func(file string, dirs []string) error
}

// realUninstallEnv is uninstall's outside world: this account's folders and schtasks.exe.
func realUninstallEnv() uninstallEnv {
	home, _ := os.UserHomeDir()
	return uninstallEnv{
		interactive:  isInteractive,
		executable:   os.Executable,
		localAppData: os.Getenv("LOCALAPPDATA"),
		appData:      os.Getenv("APPDATA"),
		home:         home,
		taskExists:   taskExists,
		deleteTask:   deleteTask,
		removePopups: removePopups,
		lockFree:     lockFree,
		selfDelete:   selfDelete,
	}
}

// digestName is a daily digest's file name, the only .md names besides URGENT.md that are
// PatchSeer's own in the digest folder.
var digestName = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}\.md$`)

// cmdUninstall removes PatchSeer from this account, when a person runs it in a console and answers
// y (sharing design §3.5, §3.10; hard rule 2's amendment): the PatchSeer task, the pop-up registration, the Start menu file
// and the program file; after a second yes (default no), %LOCALAPPDATA%\PatchSeer and, in the
// digest folder, only URGENT.md, report.html and the YYYY-MM-DD.md digests. Never the digest
// folder itself, never through a link: a link where PatchSeer's own file or folder should be is
// left where it is, and said so. Both questions come before anything is removed. A task that
// cannot be removed stops the uninstall with nothing removed.
func cmdUninstall(stdin io.Reader, stdout, stderr io.Writer, env uninstallEnv) int {
	if !env.interactive() {
		fmt.Fprintln(stderr, "uninstall must be run in a console window: it asks you to answer y")
		return 2
	}
	for _, d := range []string{env.localAppData, env.appData, env.home} {
		if d == "" || !filepath.IsAbs(d) {
			fmt.Fprintln(stderr, "could not uninstall: LOCALAPPDATA, APPDATA or the home folder is not an absolute path")
			return 1
		}
	}
	root := filepath.Join(env.localAppData, legacy.NewFolder)
	bin := filepath.Join(root, "bin")
	exe := filepath.Join(bin, "patchseer.exe")
	exeShown := `%LOCALAPPDATA%\` + legacy.NewFolder + `\bin\patchseer.exe`
	rootShown := `%LOCALAPPDATA%\` + legacy.NewFolder
	running := false
	if self, err := env.executable(); err == nil {
		running = strings.EqualFold(filepath.Clean(self), filepath.Clean(exe))
	}
	digest, digestErr := digestFolder(root, env.home)

	if code := env.lockFree(root, stderr); code != 0 {
		return code
	}
	in := bufio.NewReader(io.LimitReader(stdin, 256))
	fmt.Fprint(stdout, "Uninstall PatchSeer for this account? (y/n) ")
	if !yes(in) {
		fmt.Fprintln(stdout, "Nothing changed.")
		return 1
	}
	deleteData := false
	if digestErr != nil {
		fmt.Fprintf(stdout, "settings.json is invalid (%v), so the digest folder is not known: PatchSeer's saved state and digest files will be kept.\n", digestErr)
	} else {
		fmt.Fprintf(stdout, "Also delete PatchSeer's saved state and its own files in %s? (y/N) ", shownUnder(digest, env.home))
		deleteData = yes(in)
	}
	// Again just before anything is removed: the questions may have waited a long time.
	if code := env.lockFree(root, stderr); code != 0 {
		return code
	}

	registered, err := env.taskExists(taskName)
	if err != nil {
		fmt.Fprintf(stderr, "could not tell whether the scheduled task %s is registered (%v), so nothing was removed\n", taskName, err)
		return 1
	}
	if registered {
		if err := env.deleteTask(); err != nil {
			fmt.Fprintf(stderr, "could not remove the scheduled task %s (%v), so nothing was removed\n", taskName, err)
			return 1
		}
		fmt.Fprintf(stdout, "Removed the scheduled task %s.\n", taskName)
	} else {
		fmt.Fprintf(stdout, "The scheduled task %s was not registered.\n", taskName)
	}

	shortcut := filepath.Join(env.appData, startMenuFile)
	switch removed, err := removePlainFile(shortcut); {
	case err != nil:
		fmt.Fprintf(stdout, `The Start menu entry "PatchSeer report" was left: %v.`+"\n", err)
	case removed:
		fmt.Fprintln(stdout, `Removed "PatchSeer report" from the Start menu.`)
	}

	ok := true
	switch removed, err := env.removePopups(); {
	case err != nil:
		fmt.Fprintf(stdout, "PatchSeer's pop-up registration was left: %v.\n", err)
		ok = false
	case removed:
		fmt.Fprintln(stdout, "Removed PatchSeer's pop-up registration.")
	}
	var later []string // folders the deferred self-delete removes after the program file
	linked := plainDirOrAbsent(root) != nil || plainDirOrAbsent(bin) != nil
	switch {
	case linked:
		// A link in place of PatchSeer's folder or its bin: the file behind it is not PatchSeer's
		// to delete, directly or by the deferred self-delete (hard rule 2).
		fmt.Fprintf(stdout, "%s holds a link where PatchSeer's program folder should be, so the program was left: look at it and delete it by hand.\n", rootShown)
		ok, running = false, false
	case running:
		later = append(later, bin)
	default:
		switch removed, err := removePlainFile(exe); {
		case err != nil:
			fmt.Fprintf(stdout, "%s was left: %v.\n", exeShown, err)
			ok = false
		case removed:
			fmt.Fprintf(stdout, "Removed %s.\n", exeShown)
		}
		removeEmptyDir(bin)
	}

	if deleteData {
		if link, err := linkInside(root); err != nil {
			fmt.Fprintf(stdout, "%s holds a link (%s), so its saved state was kept: look at it and delete it by hand.\n", rootShown, link)
			ok = false
		} else {
			keep := ""
			if running {
				keep = exe
				later = append(later, root)
			}
			if err := removePlainTree(root, keep); err != nil && !errors.Is(err, fs.ErrNotExist) {
				fmt.Fprintf(stdout, "Some of %s could not be deleted: %v.\n", rootShown, err)
				ok = false
			} else {
				fmt.Fprintf(stdout, "Deleted PatchSeer's saved state, %s.\n", rootShown)
			}
		}
		n, left, foreign := removeDigestFiles(digest)
		fmt.Fprintf(stdout, "Deleted %d of PatchSeer's own files in %s; your other files there are untouched.\n", n, shownUnder(digest, env.home))
		for _, name := range left {
			fmt.Fprintf(stdout, "The digest folder holds a link or folder named %s: left as it is.\n", name)
			ok = false
		}
		if len(foreign) > 0 { // the user's own notes: leaving them is right, not a failure
			fmt.Fprintf(stdout, "Left %s there that PatchSeer did not write: %s.\n", files(len(foreign)), someOf(foreign, 3))
		}
	} else if digestErr == nil {
		fmt.Fprintf(stdout, "Kept PatchSeer's saved state (%s) and the digest folder.\n", rootShown)
	}

	if running {
		if err := env.selfDelete(exe, later); err != nil {
			fmt.Fprintf(stdout, "%s could not be set to go after this window closes (%v): delete it by hand.\n", exeShown, err)
			ok = false
		} else {
			fmt.Fprintf(stdout, "%s is removed a few seconds after this window closes.\n", exeShown)
		}
	}
	if ok {
		fmt.Fprintln(stdout, "PatchSeer is uninstalled.")
	} else {
		fmt.Fprintln(stdout, "PatchSeer is uninstalled, except what is said above.")
	}
	return 0
}

// yes reads one answer line: y or yes, any case. Anything else, or nothing, is no.
func yes(in *bufio.Reader) bool {
	line, _ := in.ReadString('\n')
	a := strings.ToLower(strings.TrimSpace(line))
	return a == "y" || a == "yes"
}

// digestFolder is the digest folder settings.json names (or the default), for the uninstall's
// second question.
func digestFolder(root, home string) (string, error) {
	s, _, err := settings.Load(filepath.Join(root, "config", "settings.json"))
	if err != nil {
		return "", err
	}
	set, err := s.Resolve(home, settings.IsDir)
	if err != nil {
		return "", err
	}
	return set.DigestFolder, nil
}

// shownUnder shows a path under the home folder as %USERPROFILE%\..., the way migrate shows paths.
func shownUnder(path, home string) string {
	if rel, err := filepath.Rel(home, path); err == nil && rel != "." && !strings.HasPrefix(rel, "..") && !filepath.IsAbs(rel) {
		return `%USERPROFILE%\` + rel
	}
	return path
}

// isLink: anything but a plain file or a plain folder (a symlink, a junction, a device).
func isLink(fi fs.FileInfo) bool {
	return fi.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 || (!fi.IsDir() && !fi.Mode().IsRegular())
}

// removePlainFile removes path when it is a plain file. Absent is (false, nil); a link or a folder
// there is left, as an error that says so.
func removePlainFile(path string) (bool, error) {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if isLink(fi) || fi.IsDir() {
		return false, errors.New("it is a link or a folder, not PatchSeer's file")
	}
	return true, os.Remove(path)
}

// removeEmptyDir removes dir only when it is a plain, empty folder.
func removeEmptyDir(dir string) {
	if fi, err := os.Lstat(dir); err == nil && fi.IsDir() && !isLink(fi) {
		os.Remove(dir) // fails, and keeps it, when not empty
	}
}

// linkInside names the first link found in root or under it (root itself included), relative to
// root; nil error when there is none. Nothing is followed: each entry is looked at with Lstat.
func linkInside(root string) (string, error) {
	fi, err := os.Lstat(root)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return ".", err
	}
	if isLink(fi) || !fi.IsDir() {
		return ".", errors.New("a link")
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return ".", err
	}
	for _, e := range entries {
		p := filepath.Join(root, e.Name())
		fi, err := os.Lstat(p)
		if err != nil {
			return e.Name(), err
		}
		if isLink(fi) {
			return e.Name(), errors.New("a link")
		}
		if fi.IsDir() {
			if name, err := linkInside(p); err != nil {
				return filepath.Join(e.Name(), name), err
			}
		}
	}
	return "", nil
}

// removePlainTree deletes the plain files and folders in dir and dir itself, bottom up, keeping
// the file keep (and so the folders holding it). Called only after linkInside found no link; a
// link met anyway is left, never followed.
func removePlainTree(dir, keep string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var first error
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		fi, err := os.Lstat(p)
		if err != nil || isLink(fi) {
			if first == nil {
				first = fmt.Errorf("%s left", e.Name())
			}
			continue
		}
		if fi.IsDir() {
			if err := removePlainTree(p, keep); err != nil && first == nil {
				first = err
			}
			continue
		}
		if keep != "" && strings.EqualFold(p, keep) {
			continue
		}
		if err := os.Remove(p); err != nil && first == nil {
			first = err
		}
	}
	if keep != "" && strings.HasPrefix(strings.ToLower(keep), strings.ToLower(dir)+string(filepath.Separator)) {
		return first
	}
	if err := os.Remove(dir); err != nil && first == nil {
		first = err
	}
	return first
}

// removeDigestFiles deletes PatchSeer's own files in the digest folder: URGENT.md, report.html and
// the YYYY-MM-DD.md digests, each only when it is a plain file that PatchSeer wrote (delivery.Ours). It
// never deletes the folder, and never reads into a folder or link. It gives how many it deleted, the
// names it could not delete, and the names that are the user's own files.
func removeDigestFiles(dir string) (n int, left, foreign []string) {
	fi, err := os.Lstat(dir)
	if err != nil || isLink(fi) || !fi.IsDir() {
		return 0, nil, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, nil, nil
	}
	for _, e := range entries {
		name := e.Name()
		if name != "URGENT.md" && name != "report.html" && !digestName.MatchString(name) {
			continue
		}
		path := filepath.Join(dir, name)
		if fi, err := os.Lstat(path); err == nil && fi.Mode().IsRegular() && !delivery.OursAt(path) {
			foreign = append(foreign, name)
			continue
		}
		removed, err := removePlainFile(path)
		if err != nil {
			left = append(left, name)
			continue
		}
		if removed {
			n++
		}
	}
	return n, left, foreign
}

func files(n int) string {
	if n == 1 {
		return "1 file"
	}
	return fmt.Sprintf("%d files", n)
}

// someOf is the first few names, and how many more there are.
func someOf(names []string, few int) string {
	if len(names) <= few {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:few], ", "), len(names)-few)
}
