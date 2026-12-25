// Package paths is the folder layout of spec §3.3, plus practice mode (spec §8.3).
package paths

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// ExeCommand is the installed program as PowerShell runs it, for a command the user is shown: the
// folder is the one docs/commands-and-shortcuts.md builds into, and it is not on the PATH.
const ExeCommand = `& "$env:LOCALAPPDATA\PatchSeer\bin\patchseer.exe"`

type Paths struct {
	Root     string // %LOCALAPPDATA%\PatchSeer
	Config   string
	State    string
	Digest   string
	Practice bool
}

func Resolve(localAppData, home string, practice bool) (Paths, error) {
	if localAppData == "" || !filepath.IsAbs(localAppData) {
		return Paths{}, fmt.Errorf("LOCALAPPDATA is not an absolute path: %q", localAppData)
	}
	if home == "" || !filepath.IsAbs(home) {
		return Paths{}, fmt.Errorf("home folder is not an absolute path: %q", home)
	}
	root := filepath.Join(localAppData, "PatchSeer")
	p := Paths{
		Root:   root,
		Config: filepath.Join(root, "config"),
		State:  filepath.Join(root, "state"),
		Digest: filepath.Join(home, "security-digest"),
	}
	if practice {
		p.State = filepath.Join(root, "practice", "state")
		p.Digest = filepath.Join(root, "practice", "digest")
		p.Practice = true
	}
	return p, nil
}

// WithDigest returns p with the digest folder set to dir (settings.json digest_folder, already
// checked by settings.Resolve). A practice run keeps its own practice digest folder.
func (p Paths) WithDigest(dir string) Paths {
	if !p.Practice {
		p.Digest = dir
	}
	return p
}

func FromEnv(practice bool) (Paths, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Paths{}, err
	}
	return Resolve(os.Getenv("LOCALAPPDATA"), home, practice)
}

// PreparePractice replaces the practice state with a fresh copy of the real state, subfolders
// included (sources\health.json and the cached bodies), so a practice run sees real history but
// can never write to it. Lock files are not copied. A link or junction is neither followed nor
// copied: a write through a copied junction would land in the real folder it points to.
func PreparePractice(real, practice Paths) error {
	marker := string(filepath.Separator) + "practice" + string(filepath.Separator)
	if !practice.Practice || !strings.Contains(practice.State+string(filepath.Separator), marker) {
		return fmt.Errorf("refusing to prepare %q: not a practice state folder", practice.State)
	}
	if err := os.RemoveAll(practice.State); err != nil {
		return err
	}
	if err := os.MkdirAll(practice.State, 0o700); err != nil {
		return err
	}
	return filepath.WalkDir(real.State, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if path == real.State && errors.Is(err, fs.ErrNotExist) {
				return nil // no real state yet: nothing to copy
			}
			return err
		}
		if path == real.State {
			return nil
		}
		rel, err := filepath.Rel(real.State, path)
		if err != nil {
			return err
		}
		dst := filepath.Join(practice.State, rel)
		switch t := d.Type(); {
		case t == fs.ModeDir:
			return os.Mkdir(dst, 0o700)
		case t != 0: // a symlink, a junction (Go reports it as ModeIrregular) or another special entry
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		case strings.HasSuffix(d.Name(), ".lock"):
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(dst, b, 0o600)
	})
}
