// Package inventory reads what is installed (spec §4). Readers only read; each reports a count
// so a reader that silently returns nothing is caught by its floor.
package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"slices"

	"github.com/patchseer/patchseer/internal/textsafe"
)

type Kind string

const (
	KindProgram       Kind = "program"
	KindWingetPackage Kind = "winget_package"
	KindStoreApp      Kind = "store_app"
	KindWindows       Kind = "windows"
	KindPackage       Kind = "package"
	KindClaudeCode    Kind = "claude_code"
	KindClaudePlugin  Kind = "claude_plugin"
	KindMCPServer     Kind = "mcp_server"
	KindVSCodeExt     Kind = "vscode_extension"
	KindBrowserExt    Kind = "browser_extension"
	// KindComponent is a versioned part bundled inside an installed program (Docker Desktop's
	// engine): it carries the part's own version, and Extra["reader"] names its reader.
	KindComponent Kind = "component"
)

type Item struct {
	Kind      Kind              `json:"kind"`
	Name      string            `json:"name"`
	Version   string            `json:"version,omitempty"`
	Publisher string            `json:"publisher,omitempty"`
	ID        string            `json:"id,omitempty"`        // exact identifier: extension ID, package id, ...
	Ecosystem string            `json:"ecosystem,omitempty"` // packages: npm, PyPI, crates.io, Go
	Public    bool              `json:"public,omitempty"`    // packages: resolved from a public registry
	Source    string            `json:"source,omitempty"`    // where it was read
	Sources   []string          `json:"sources,omitempty"`   // every place, Source first, when a package was read in more than one
	Extra     map[string]string `json:"extra,omitempty"`
	// CopyExtra is the Extra of each place after the first, by place.
	CopyExtra map[string]map[string]string `json:"copy_extra,omitempty"`
}

// Copies is every place the item was read.
func (it Item) Copies() []string {
	if len(it.Sources) > 0 {
		return it.Sources
	}
	return []string{it.Source}
}

// At is the item as it was read in one place, with that place's own details. known is false when
// there are none: another place, or an inventory.json from before they were kept.
func (it Item) At(place string) (one Item, known bool) {
	extra, known := it.CopyExtra[place]
	if place == it.Source {
		extra, known = it.Extra, true
	}
	it.Source, it.Sources, it.Extra, it.CopyExtra = place, nil, extra, nil
	return it, known
}

// addCopy puts it in merged under k: the first one read is the item, and a later one adds only the
// place it was read, with its details. The list stays one item for each package and version.
func addCopy(merged map[string]Item, k string, it Item) {
	first, dup := merged[k]
	if !dup {
		merged[k] = it
		return
	}
	if copies := first.Copies(); !slices.Contains(copies, it.Source) {
		first.Sources = append(copies, it.Source)
		if first.CopyExtra == nil {
			first.CopyExtra = map[string]map[string]string{}
		}
		first.CopyExtra[it.Source] = it.Extra
		merged[k] = first
	}
}

type Result struct {
	Reader  string         `json:"reader"`
	Present bool           `json:"present"` // what this reader reads exists on this machine
	Items   []Item         `json:"-"`
	Count   int            `json:"count"` // entries successfully parsed (may exceed len(Items))
	Skipped map[string]int `json:"skipped,omitempty"`
	Err     string         `json:"error,omitempty"`
	// Empty is positive evidence that the user's list has no entries: the list is in the file,
	// and every file was read. Evaluate then says "empty" instead of "below_floor".
	Empty bool `json:"empty,omitempty"`
	// Units is how many containers were read: lockfiles, environments, profiles, configuration
	// files; 0 for a reader without containers. A floor is re-set when they change (Question 43).
	Units int `json:"units,omitempty"`
	// Unread is how many files or folders were present but not read (locked, unparseable, on a
	// missing drive or a network share). The runner resolves nothing from a reader with any
	// (Question 42): what it did not read is not examined.
	Unread int `json:"unread,omitempty"`
}

type Reader interface {
	Name() string
	Read(ctx context.Context) Result
}

// cleanText is how every reader stores untrusted text (spec §7.2).
func cleanText(s string) (string, bool) { return textsafe.Clean(s) }

// markHidden records on the item that cleaning removed something from text read for it (any
// removed flag true): what is stored is clean, and the item says it was not clean as read.
func markHidden(it Item, removed ...bool) Item {
	for _, r := range removed {
		if r {
			if it.Extra == nil {
				it.Extra = map[string]string{}
			}
			it.Extra["hidden_text_removed"] = "1"
			break
		}
	}
	return it
}

// osCause is the operating system's reason without the path: an *fs.PathError prints the full
// path (user name, project folders), and reader errors go into status.json and /doctor rows.
func osCause(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

// decodeError is fixed text for a JSON file that did not decode: only the byte offset of the
// problem is kept. Go's own message is never used: from Go 1.27 a type error names the JSON path
// to the bad value, map keys included (a project folder, an MCP server, a plugin or an extension
// ID), and can quote the value itself.
func decodeError(file string, err error) string {
	var syn *json.SyntaxError
	if errors.As(err, &syn) {
		return fmt.Sprintf("%s is not in the expected format (byte %d)", file, syn.Offset)
	}
	var typ *json.UnmarshalTypeError
	if errors.As(err, &typ) {
		return fmt.Sprintf("%s is not in the expected format (byte %d)", file, typ.Offset)
	}
	return file + " is not valid JSON"
}

func newResult(reader string) Result {
	return Result{Reader: reader, Present: true, Skipped: map[string]int{}}
}
