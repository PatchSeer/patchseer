package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// VSCode reads VS Code's own extension list file instead of launching `code`: same data, no
// process to run.
type VSCode struct{ Home string }

func (VSCode) Name() string { return "vscode" }

// Read reads VS Code's extension list and, when installed, VS Code Insiders' (milestone 3d,
// deviation 11): each item says its channel. Present when either list exists; Empty when every
// list read was [].
func (v VSCode) Read(ctx context.Context) Result {
	res := newResult("vscode")
	res.Present = false
	empty := true
	for _, l := range []struct{ folder, channel string }{{".vscode", "stable"}, {".vscode-insiders", "insiders"}} {
		p := filepath.Join(v.Home, l.folder, "extensions", "extensions.json")
		b, err := os.ReadFile(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		res.Present = true
		if err != nil {
			res.Err = "extensions.json unreadable: " + osCause(err).Error()
			return res
		}
		var rows []struct {
			Identifier struct {
				ID string `json:"id"`
			} `json:"identifier"`
			Version string `json:"version"`
		}
		if err := json.Unmarshal(b, &rows); err != nil {
			res.Err = "extensions.json unreadable: " + err.Error()
			return res
		}
		res.Units++                                    // an extensions file, read (Question 43)
		empty = empty && rows != nil && len(rows) == 0 // [] (null proves nothing)
		for _, r := range rows {
			res.Count++
			id, r1 := cleanText(strings.ToLower(r.Identifier.ID))
			ver, r2 := cleanText(r.Version)
			res.Items = append(res.Items, markHidden(Item{Kind: KindVSCodeExt, Name: id, ID: id, Version: ver, Source: p,
				Extra: map[string]string{"channel": l.channel}}, r1, r2))
		}
	}
	res.Empty = res.Present && empty
	return res
}
