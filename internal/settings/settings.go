// Package settings reads config\settings.json, the user's own choices (spec §1 amendment,
// 2026-10-20): project folders, the digest folder, phone bulletins and sources always fetched. The
// file is optional: missing means plain defaults. An invalid file stops the run (exit 3), so a
// mistyped choice is never silently replaced by a default.
package settings

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/patchseer/patchseer/internal/legacy"
)

// Schema is what a new settings file is written with. SchemaV1 is still read: it is the file the
// rename's migration wrote, and it means a visible scheduled window (installer plan, Task 1).
const (
	Schema   = "patchseer-settings@2"
	SchemaV1 = "patchseer-settings@1"
)

// The scheduled_window values (sharing design §3.5, §3.9).
const (
	WindowHidden  = "hidden"
	WindowVisible = "visible"
)

// Settings is config\settings.json as the user wrote it. Every field but schema is optional.
type Settings struct {
	Schema         string   `json:"schema"`
	ProjectRoots   []string `json:"project_roots,omitempty"`   // absolute folders holding code; none = auto-detect
	DigestFolder   string   `json:"digest_folder,omitempty"`   // default <home>\security-digest
	PhoneBulletins []string `json:"phone_bulletins,omitempty"` // bulletin names; the runner checks them against sources.json
	AlwaysFetch    []string `json:"always_fetch,omitempty"`    // source IDs; checked against sources.json by the runner (Task 20)
	// ScheduledWindow is "hidden" or "visible" (schema @2 only). A pointer, so a field written as ""
	// is refused instead of being read as missing.
	ScheduledWindow *string `json:"scheduled_window,omitempty"`
	// Popups turns a kind of Windows pop-up off (schema @2 only).
	Popups *PopupSettings `json:"popups,omitempty"`
	// UpdateCheck turns the daily check for a newer PatchSeer off (schema @2 only).
	UpdateCheck *bool `json:"update_check,omitempty"`
}

// PopupSettings: a field that is not given is on.
type PopupSettings struct {
	Urgent *bool `json:"urgent,omitempty"`
	Weekly *bool `json:"weekly,omitempty"`
	// NewVersion: one when a newer PatchSeer is out.
	NewVersion *bool `json:"new_version,omitempty"`
}

// UnmarshalJSON names the popups field in its errors, and refuses a key it does not know.
func (p *PopupSettings) UnmarshalJSON(b []byte) error {
	type plain PopupSettings
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	err := dec.Decode((*plain)(p))
	switch {
	case err == nil:
		return nil
	case strings.HasPrefix(err.Error(), "json: unknown field"):
		return errPopupsField
	}
	return errPopupsType
}

var (
	errPopupsField = errors.New("popups has an unknown field (known: urgent, weekly, new_version)")
	errPopupsType  = errors.New("popups has the wrong type")
)

// Resolved is Settings checked and filled with defaults: what a run uses.
type Resolved struct {
	ProjectRoots     []string        // absolute, existing folders
	ProjectRootsAuto bool            // true when no project_roots were given and the defaults were looked for
	MissingRoots     int             // configured roots that do not exist (a fixed-text Note, not a failure)
	DigestFolder     string          // absolute; not a drive root, not the home folder (spec §7.6)
	PhoneBulletins   map[string]bool // never nil
	AlwaysFetch      map[string]bool // never nil
	// WindowHidden: the scheduled task runs with no visible window. True with no settings file and
	// for an @2 file without the field (a new install); false for an @1 file (the migrated install).
	WindowHidden bool
	// Which Windows pop-ups are shown. Each is on unless turned off.
	PopupUrgent, PopupWeekly, PopupNewVersion bool
	// UpdateCheck: ask GitHub once a day whether a newer PatchSeer is out. On unless turned off.
	UpdateCheck bool
}

// DefaultRootCandidates are the folders under the home folder looked for when project_roots is not
// given, in this order: where code commonly lives on Windows (Visual Studio's source\repos, GitHub
// Desktop's Documents\GitHub, and common hand-made names).
var DefaultRootCandidates = []string{"projects", `source\repos`, `Documents\GitHub`, "repos", "code", "dev", "src"}

var (
	sourceID     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	bulletinName = regexp.MustCompile(`^[a-z0-9_-]+$`) // as in a sources.json "phone_bulletins:<name>" gate
	knownFields  = []string{"schema", "project_roots", "digest_folder", "phone_bulletins", "always_fetch", "scheduled_window", "popups", "update_check"}
)

// Load reads the settings file at path. A missing file is the zero Settings with found false.
// Unknown fields, more than one JSON value and a schema other than Schema or SchemaV1 are refused,
// and so is an @1 file holding a field only @2 has. Errors are
// fixed text naming the field, never its value: a value, or a mistyped field name, can be a path
// holding the user name.
func Load(path string) (s Settings, found bool, err error) {
	s, found, err = load(path, Schema, SchemaV1)
	if err == nil && s.Schema == SchemaV1 && s.ScheduledWindow != nil {
		return Settings{}, true, fmt.Errorf("scheduled_window needs schema %q", Schema)
	}
	if err == nil && s.Schema == SchemaV1 && s.Popups != nil {
		return Settings{}, true, fmt.Errorf("popups needs schema %q", Schema)
	}
	if err == nil && s.Schema == SchemaV1 && s.UpdateCheck != nil {
		return Settings{}, true, fmt.Errorf("update_check needs schema %q", Schema)
	}
	return s, found, err
}

// LoadOld reads a settings file written before the rename (schema legacy.SettingsSchema) with
// every other rule of Load, for `patchseer migrate` to check before it moves anything.
func LoadOld(path string) (s Settings, found bool, err error) {
	return load(path, legacy.SettingsSchema)
}

// load reads path and accepts the first schema in want or any after it; an error names the first.
func load(path string, want ...string) (s Settings, found bool, err error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Settings{}, false, nil
	}
	if err != nil {
		var pe *fs.PathError
		if errors.As(err, &pe) {
			err = pe.Err // the operating-system cause, without the path
		}
		return Settings{}, true, fmt.Errorf("cannot be read: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return Settings{}, true, decodeError(err)
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		return Settings{}, true, errors.New("holds more than one JSON value")
	}
	if want[0] == Schema && s.Schema == legacy.SettingsSchema {
		return Settings{}, true, errors.New("settings.json uses the old schema: run patchseer migrate")
	}
	if !slices.Contains(want, s.Schema) {
		return Settings{}, true, fmt.Errorf("schema must be %q", want[0])
	}
	return s, true, nil
}

// decodeError turns a JSON error into fixed text. A field is named only when it is one of ours.
func decodeError(err error) error {
	for _, e := range []error{errPopupsField, errPopupsType} {
		if errors.Is(err, e) {
			return e
		}
	}
	var te *json.UnmarshalTypeError
	if errors.As(err, &te) {
		field, _, _ := strings.Cut(te.Field, ".")
		if i := slices.Index(knownFields, field); i >= 0 {
			return fmt.Errorf("%s has the wrong type", knownFields[i])
		}
		return errors.New("is not one JSON object")
	}
	if strings.HasPrefix(err.Error(), "json: unknown field") {
		return fmt.Errorf("has an unknown field (known: %s)", strings.Join(knownFields, ", "))
	}
	return errors.New("is not valid JSON")
}

// Resolve checks s and fills in the defaults against the home folder. isDir reports whether a path
// is an existing folder (IsDir in real runs). A configured root that does not exist is counted, not
// refused: a project drive can be unplugged. Errors are fixed text naming the field, never its value.
func (s Settings) Resolve(home string, isDir func(string) bool) (Resolved, error) {
	if !filepath.IsAbs(home) {
		return Resolved{}, errors.New("the home folder is not an absolute path")
	}
	home = filepath.Clean(home)
	r := Resolved{PhoneBulletins: map[string]bool{}, AlwaysFetch: map[string]bool{}}
	r.PopupUrgent, r.PopupWeekly, r.PopupNewVersion = true, true, true
	if p := s.Popups; p != nil {
		r.PopupUrgent = p.Urgent == nil || *p.Urgent
		r.PopupWeekly = p.Weekly == nil || *p.Weekly
		r.PopupNewVersion = p.NewVersion == nil || *p.NewVersion
	}
	r.UpdateCheck = s.UpdateCheck == nil || *s.UpdateCheck
	r.WindowHidden = s.Schema != SchemaV1 // no file (schema "") or @2: hidden; @1: visible, as it always was
	if w := s.ScheduledWindow; w != nil {
		switch *w {
		case WindowHidden:
			r.WindowHidden = true
		case WindowVisible:
			r.WindowHidden = false
		default:
			return Resolved{}, errors.New(`scheduled_window: must be "hidden" or "visible"`)
		}
	}
	if len(s.ProjectRoots) == 0 {
		r.ProjectRootsAuto = true
		for _, c := range DefaultRootCandidates {
			if p := filepath.Join(home, c); isDir(p) {
				r.ProjectRoots = append(r.ProjectRoots, p)
			}
		}
	}
	var seen []string
	for _, root := range s.ProjectRoots {
		c := filepath.Clean(root)
		switch {
		case !filepath.IsAbs(c):
			return Resolved{}, errors.New("project_roots: an entry is not an absolute path")
		case isDriveRoot(c):
			return Resolved{}, errors.New("project_roots: an entry is a drive root")
		case slices.ContainsFunc(seen, func(o string) bool { return strings.EqualFold(o, c) }):
			return Resolved{}, errors.New("project_roots: an entry is listed twice")
		}
		seen = append(seen, c)
		if isDir(c) {
			r.ProjectRoots = append(r.ProjectRoots, c)
		} else {
			r.MissingRoots++
		}
	}
	r.DigestFolder = filepath.Join(home, "security-digest")
	if s.DigestFolder != "" {
		r.DigestFolder = filepath.Clean(s.DigestFolder)
	}
	switch d := r.DigestFolder; {
	case !filepath.IsAbs(d):
		return Resolved{}, errors.New("digest_folder: not an absolute path")
	case isDriveRoot(d):
		return Resolved{}, errors.New("digest_folder: a drive root")
	case strings.EqualFold(d, home):
		return Resolved{}, errors.New("digest_folder: the home folder")
	}
	for _, b := range s.PhoneBulletins {
		if !bulletinName.MatchString(b) { // which names exist is the source list's: the runner checks
			return Resolved{}, errors.New("phone_bulletins: an entry is not a bulletin name (lowercase letters, digits, dashes and underscores)")
		}
		r.PhoneBulletins[b] = true
	}
	for _, id := range s.AlwaysFetch {
		if !sourceID.MatchString(id) {
			return Resolved{}, errors.New("always_fetch: an entry is not a source ID (lowercase letters, digits and dashes)")
		}
		r.AlwaysFetch[id] = true
	}
	return r, nil
}

// DigestFolder is the digest folder when the rest of settings.json cannot be used: the one it names, when
// that alone is readable and allowed, else the default one in home.
func DigestFolder(path, home string) string {
	var s struct {
		Folder string `json:"digest_folder"`
	}
	if b, err := os.ReadFile(path); err == nil && json.Unmarshal(b, &s) == nil {
		if r, err := (Settings{DigestFolder: s.Folder}).Resolve(home, func(string) bool { return false }); err == nil {
			return r.DigestFolder
		}
	}
	return filepath.Join(filepath.Clean(home), "security-digest")
}

// isDriveRoot: C:\ or \\server\share\ (a cleaned path that is its own parent).
func isDriveRoot(p string) bool { return filepath.Dir(p) == p }

// IsDir reports whether path is an existing folder (links followed), for Resolve in real runs.
func IsDir(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.IsDir()
}
