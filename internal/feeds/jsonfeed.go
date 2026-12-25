package feeds

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// ParseJSON extracts items as described by cfg.Items (see the table in the plan, Task 4).
func ParseJSON(body []byte, cfg Config, fetched time.Time) ([]Item, error) {
	body = bytes.TrimPrefix(body, utf8BOM)
	if rest, ok := strings.CutPrefix(cfg.Items, "[]/"); ok {
		return parseJSONStream(body, strings.Split(rest, "+"), cfg, fetched)
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("json: %w", err)
	}
	var items []Item
	switch cfg.Items {
	case "":
		arr, ok := doc.([]any)
		if !ok {
			return nil, errors.New("json: document is not an array")
		}
		items = appendObjects(items, arr, cfg, fetched)
	case "$values":
		obj, ok := doc.(map[string]any)
		if !ok {
			return nil, errors.New("json: document is not an object")
		}
		keys := make([]string, 0, len(obj))
		for k := range obj {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if m, ok := obj[k].(map[string]any); ok {
				items = appendItem(items, m, k, cfg, fetched)
			}
		}
	default:
		obj, ok := doc.(map[string]any)
		if !ok {
			return nil, errors.New("json: document is not an object")
		}
		for _, key := range strings.Split(cfg.Items, "+") {
			arr, ok := obj[key].([]any)
			if !ok {
				return nil, fmt.Errorf("json: no array %q", clean(key))
			}
			items = appendObjects(items, arr, cfg, fetched)
		}
	}
	return items, nil
}

// parseJSONStream reads a top-level array one element at a time, so a 25 MB file (the CVE
// deltaLog) never sits in memory as a decoded tree (spec §9: peak memory under 200 MB).
func parseJSONStream(body []byte, keys []string, cfg Config, fetched time.Time) ([]Item, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("json: %w", err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '[' {
		return nil, errors.New("json: document is not an array")
	}
	var items []Item
	for dec.More() {
		var el map[string]any
		if err := dec.Decode(&el); err != nil {
			return nil, fmt.Errorf("json: %w", err)
		}
		for _, k := range keys {
			arr, ok := el[k].([]any)
			if !ok {
				return nil, fmt.Errorf("json: element without array %q", clean(k))
			}
			items = appendObjects(items, arr, cfg, fetched)
		}
	}
	if _, err := dec.Token(); err != nil {
		return nil, fmt.Errorf("json: %w", err)
	}
	return items, nil
}

func appendObjects(items []Item, arr []any, cfg Config, fetched time.Time) []Item {
	for _, v := range arr {
		if m, ok := v.(map[string]any); ok {
			items = appendItem(items, m, "", cfg, fetched)
		}
	}
	return items
}

func appendItem(items []Item, m map[string]any, key string, cfg Config, fetched time.Time) []Item {
	id := key
	if cfg.ID != "$key" {
		id = str(m[cfg.ID])
	}
	if strings.TrimSpace(id) == "" {
		return items
	}
	date := ""
	if cfg.Date != "" {
		date = str(m[cfg.Date])
	}
	title := firstNonEmpty(str(m["title"]), str(m["summary"]), str(m["vulnerabilityName"]), str(m["name"]))
	link := firstNonEmpty(str(m["html_url"]), str(m["frontend_link"]), str(m["link"]), str(m["githubLink"]))
	return append(items, newItem(id, title, link, date, fetched))
}

func str(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	}
	return ""
}
