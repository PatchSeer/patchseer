package legacy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// The two new names Move writes. legacy imports nothing from the project, so it keeps its own copy;
// cmd/patchseer's TestLegacyNewNamesMatchTheProgram fails if they drift from paths and settings.
const (
	NewFolder         = "PatchSeer"
	NewSettingsSchema = "patchseer-settings@1"
)

// Status is what Check finds under %LOCALAPPDATA%.
type Status int

const (
	NothingToMove Status = iota // neither folder exists
	AlreadyMoved                // only the new folder exists
	ReadyToMove                 // only the old folder exists
	BothExist                   // both exist: a half-done move or a hand-made folder; refused
)

// Moved lists what Move did after the rename.
type Moved struct {
	SettingsRewritten bool // config\settings.json now has NewSettingsSchema; the original is beside it
	OldExeRemoved     bool // bin\<ExeName> (that one file) was removed
}

// SettingsBackup is the name the original settings.json keeps beside the rewritten one.
const SettingsBackup = "settings.json.bak-" + Folder

// Check reports which of the two data folders exist. Each must be a real folder: a file, a link or
// a junction by either name is an error, never a guess.
func Check(localAppData string) (Status, error) {
	old, err := isFolder(filepath.Join(localAppData, Folder))
	if err != nil {
		return 0, err
	}
	nw, err := isFolder(filepath.Join(localAppData, NewFolder))
	if err != nil {
		return 0, err
	}
	switch {
	case old && nw:
		return BothExist, nil
	case old:
		return ReadyToMove, nil
	case nw:
		return AlreadyMoved, nil
	}
	return NothingToMove, nil
}

// isFolder: false when nothing is there; an error for anything that is not a plain folder.
func isFolder(p string) (bool, error) {
	fi, err := os.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !fi.IsDir() || fi.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
		return false, fmt.Errorf("%s is not a plain folder (a file, a link or a junction): move it by hand", p)
	}
	return true, nil
}

// Move moves the old data folder to the new one with ONE rename, then, inside the new folder,
// rewrites config\settings.json's schema (every other byte kept, the original left as
// SettingsBackup) and removes bin\<ExeName>, that one plain file. Everything that can be refused
// is checked before the rename, so a refusal or a failed rename changes nothing. Nothing is
// followed through a link and nothing is deleted recursively.
func Move(localAppData string, rename func(old, new string) error) (Moved, error) {
	var m Moved
	st, err := Check(localAppData)
	if err != nil {
		return m, err
	}
	if st != ReadyToMove {
		return m, errors.New("the folders are not in the state to move (only the old one must exist)")
	}
	oldRoot := filepath.Join(localAppData, Folder)
	newRoot := filepath.Join(localAppData, NewFolder)

	orig, found, err := readPlainFile(filepath.Join(oldRoot, "config", "settings.json"))
	if err != nil {
		return m, fmt.Errorf("settings.json: %w", err)
	}
	var rewritten []byte
	if found {
		if rewritten, err = rewriteSchema(orig); err != nil {
			return m, fmt.Errorf("settings.json: %w", err)
		}
	}
	if err := rename(oldRoot, newRoot); err != nil {
		return m, fmt.Errorf("the move failed: %w", err)
	}

	if found {
		cfg := filepath.Join(newRoot, "config")
		if err := writeNew(filepath.Join(cfg, SettingsBackup), orig); err != nil {
			return m, fmt.Errorf("moved, but the settings backup was not written: %w", err)
		}
		tmp := filepath.Join(cfg, "settings.json.migrating")
		if err := writeNew(tmp, rewritten); err != nil {
			return m, fmt.Errorf("moved, but settings.json was not rewritten: %w", err)
		}
		if err := os.Rename(tmp, filepath.Join(cfg, "settings.json")); err != nil {
			os.Remove(tmp)
			return m, fmt.Errorf("moved, but settings.json was not rewritten: %w", err)
		}
		m.SettingsRewritten = true
	}

	exe := filepath.Join(newRoot, "bin", ExeName)
	if fi, err := os.Lstat(exe); err == nil && fi.Mode().IsRegular() {
		if err := os.Remove(exe); err != nil {
			return m, fmt.Errorf("moved, but the old program file was not removed: %w", err)
		}
		m.OldExeRemoved = true
	}
	return m, nil
}

// readPlainFile reads p when it is a plain file. Missing is (nil, false, nil); anything else
// there (a folder, a link) is an error.
func readPlainFile(p string) ([]byte, bool, error) {
	fi, err := os.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if !fi.Mode().IsRegular() {
		return nil, false, errors.New("is not a plain file")
	}
	b, err := os.ReadFile(p)
	return b, err == nil, err
}

// writeNew creates p (it must not exist yet) holding b.
func writeNew(p string, b []byte) error {
	f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(b)
	return errors.Join(werr, f.Close())
}

// rewriteSchema replaces the value of the one top-level "schema" field, which must be
// SettingsSchema, with NewSettingsSchema, and keeps every other byte: spacing, field order and
// line endings as the user left them. Anything it cannot rewrite exactly is an error.
func rewriteSchema(b []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, errors.New("is not one JSON object")
	}
	start, end, seen := 0, 0, 0
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return nil, errors.New("is not valid JSON")
		}
		keyEnd := int(dec.InputOffset())
		if key != "schema" {
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return nil, errors.New("is not valid JSON")
			}
			continue
		}
		var v string
		if err := dec.Decode(&v); err != nil {
			return nil, errors.New("schema is not a string")
		}
		if v != SettingsSchema {
			return nil, fmt.Errorf("schema is not %q", SettingsSchema)
		}
		seen++
		end = int(dec.InputOffset())
		colon := bytes.IndexByte(b[keyEnd:end], ':')
		quote := -1
		if colon >= 0 {
			quote = bytes.IndexByte(b[keyEnd+colon:end], '"')
		}
		if quote < 0 {
			return nil, errors.New("schema could not be found in the text")
		}
		start = keyEnd + colon + quote
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, errors.New("is not valid JSON")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("holds more than one JSON value")
	}
	if seen != 1 {
		return nil, fmt.Errorf("has %d schema fields (want 1)", seen)
	}
	out := make([]byte, 0, len(b)+8)
	out = append(out, b[:start]...)
	out = append(out, '"')
	out = append(out, NewSettingsSchema...)
	out = append(out, '"')
	out = append(out, b[end:]...)
	var check struct {
		Schema string `json:"schema"`
	}
	if err := json.Unmarshal(out, &check); err != nil || check.Schema != NewSettingsSchema {
		return nil, errors.New("the rewrite did not check out")
	}
	return out, nil
}
