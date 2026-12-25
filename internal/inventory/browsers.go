package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

type Browser struct {
	ReaderName  string // chrome | brave | edge, and their channels: chrome_beta, edge_canary, ...
	UserDataDir string
	// Channel is the install's channel (stable, beta, dev, canary, nightly), written on every item:
	// a channel install is counted, never compared with the stable fix line, and only stable
	// Chrome's extension IDs go to the update-check (spec §2.3 unchanged; deviations 11, 12).
	Channel string
}

// BrowserReaders are the stable browsers and their channel installs, each with its own user-data
// folder under LOCALAPPDATA (milestone 3d; the canary folders are named "SxS").
func BrowserReaders(localAppData string) []Reader {
	b := func(name, channel string, folder ...string) Reader {
		return Browser{ReaderName: name, UserDataDir: filepath.Join(append(append([]string{localAppData}, folder...), "User Data")...), Channel: channel}
	}
	return []Reader{
		b("chrome", "stable", "Google", "Chrome"),
		b("chrome_beta", "beta", "Google", "Chrome Beta"),
		b("chrome_dev", "dev", "Google", "Chrome Dev"),
		b("chrome_canary", "canary", "Google", "Chrome SxS"),
		b("brave", "stable", "BraveSoftware", "Brave-Browser"),
		b("brave_beta", "beta", "BraveSoftware", "Brave-Browser-Beta"),
		b("brave_nightly", "nightly", "BraveSoftware", "Brave-Browser-Nightly"),
		b("edge", "stable", "Microsoft", "Edge"),
		b("edge_beta", "beta", "Microsoft", "Edge Beta"),
		b("edge_dev", "dev", "Microsoft", "Edge Dev"),
		b("edge_canary", "canary", "Microsoft", "Edge SxS"),
	}
}

func (b Browser) Name() string { return b.ReaderName }

var profileDir = regexp.MustCompile(`^(Default|Profile [0-9]+)$`)

func (b Browser) Read(ctx context.Context) Result {
	res := newResult(b.ReaderName)
	entries, err := os.ReadDir(b.UserDataDir)
	if errors.Is(err, fs.ErrNotExist) {
		res.Present = false
		return res
	}
	if err != nil {
		res.Err = "browser profile folder unreadable: " + osCause(err).Error()
		return res
	}
	profiles := 0
	for _, e := range entries {
		if !e.IsDir() || !profileDir.MatchString(e.Name()) {
			continue
		}
		prof := filepath.Join(b.UserDataDir, e.Name())
		data, err := os.ReadFile(filepath.Join(prof, "Secure Preferences"))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			res.Err = fmt.Sprintf("%s Secure Preferences: %v", e.Name(), osCause(err))
			return res
		}
		profiles++
		// An unpacked extension's path comes from Secure Preferences: never opened on a share (Question 57).
		items, n, skipped, err := parseSecurePreferences(data, filepath.Join(prof, "Extensions"), readLocal(os.ReadFile))
		if err != nil { // a type error would name an extension ID
			res.Err = e.Name() + " " + decodeError("Secure Preferences", err) + "; the browser may be rewriting it"
			return res
		}
		res.Count += n
		for k, v := range skipped {
			res.Skipped[k] += v
		}
		for _, it := range items {
			it.Extra["browser"], it.Extra["profile"] = b.ReaderName, e.Name()
			if b.Channel != "" {
				it.Extra["channel"] = b.Channel
			}
			res.Items = append(res.Items, it)
		}
	}
	if profiles == 0 && neverOpened(b.UserDataDir, entries) {
		res.Present = false // installed, and nothing to read yet: the installer makes the folder
		res.Skipped[SkipNoProfileYet] = 1
		return res
	}
	if profiles == 0 {
		res.Err = "browser folder exists but no profile has a readable Secure Preferences"
	}
	res.Units = profiles // profiles read (Question 43)
	return res
}

// SkipNoProfileYet says why an installed browser is not_present: it was never opened.
const SkipNoProfileYet = "no_profile_yet"

// neverOpened says no profile exists yet: no folder holds a preference file, whatever its name. Every
// profile a browser has opened holds both. not_present clears the browser's open findings, so a link,
// or a file that cannot be looked at, is not "none". The two built-in profiles are nobody's.
func neverOpened(userData string, entries []fs.DirEntry) bool {
	for _, e := range entries {
		if e.Name() == "System Profile" || e.Name() == "Guest Profile" || e.Type().IsRegular() {
			continue
		}
		if !e.IsDir() {
			return false
		}
		for _, f := range []string{"Preferences", "Secure Preferences"} {
			if _, err := os.Lstat(filepath.Join(userData, e.Name(), f)); !errors.Is(err, fs.ErrNotExist) {
				return false
			}
		}
	}
	return true
}

var extensionID = regexp.MustCompile(`^[a-p]{32}$`)

type spManifest struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	UpdateURL string `json:"update_url"`
}

func parseSecurePreferences(b []byte, extensionsDir string, readFile func(string) ([]byte, error)) ([]Item, int, map[string]int, error) {
	var doc struct {
		Extensions struct {
			Settings map[string]struct {
				Location       *int            `json:"location"`
				Manifest       *spManifest     `json:"manifest"`
				Path           string          `json:"path"`
				FromWebstore   bool            `json:"from_webstore"`
				DisableReasons json.RawMessage `json:"disable_reasons"`
			} `json:"settings"`
		} `json:"extensions"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, 0, nil, err
	}
	skipped := map[string]int{}
	var items []Item
	n := 0
	ids := make([]string, 0, len(doc.Extensions.Settings))
	for id := range doc.Extensions.Settings {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		s := doc.Extensions.Settings[id]
		if s.Location == nil {
			skipped["partial entry"]++
			continue
		}
		if !extensionID.MatchString(id) {
			skipped["malformed id"]++
			continue
		}
		n++
		loc := *s.Location
		if loc == 5 || loc == 10 {
			skipped["browser component"]++
			continue
		}
		m := s.Manifest
		if m == nil && s.Path != "" {
			mp := s.Path
			if !filepath.IsAbs(mp) {
				mp = filepath.Join(extensionsDir, mp)
			}
			raw, err := readFile(filepath.Join(mp, "manifest.json"))
			switch {
			case err == nil:
				var dm spManifest
				if json.Unmarshal(raw, &dm) == nil {
					m = &dm
				}
			case errors.Is(err, errRemote): // counted: the item stays, without its name
				skipped["unpacked extension on a network share (manifest not read)"]++
			}
		}
		extra := map[string]string{"location": fmt.Sprint(loc)}
		name, version, update := "", "", ""
		if m == nil {
			extra["manifest"] = "missing"
		} else {
			name, version, update = m.Name, m.Version, m.UpdateURL
		}
		switch {
		case loc == 4:
			extra["store"] = "unpacked"
		case strings.Contains(update, "clients2.google.com"), update == "" && s.FromWebstore:
			extra["store"] = "chrome_web_store"
		case strings.Contains(update, "edge.microsoft.com"):
			extra["store"] = "edge_addons"
		default:
			extra["store"] = "other"
		}
		if r := strings.TrimSpace(string(s.DisableReasons)); r != "" && r != "[]" && r != "0" && r != "null" {
			extra["disabled"] = "1"
		}
		cn, c1 := cleanText(name)
		cv, c2 := cleanText(version)
		if c1 || c2 {
			extra["hidden_text_removed"] = "1"
		}
		items = append(items, Item{Kind: KindBrowserExt, Name: cn, Version: cv, ID: id, Source: "Secure Preferences", Extra: extra})
	}
	return items, n, skipped, nil
}
