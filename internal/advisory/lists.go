package advisory

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// RemovedExtension is one row of the VS Marketplace's RemovedPackages list.
type RemovedExtension struct {
	ID, Date, Type string
	Malicious      bool
}

// ParseRemovedPackages reads RemovedPackages.md: the table whose header row has the cells
// "Extension Identifier", "Removal Date" and "Type", in any order. IDs are lower-cased (the
// Marketplace compares them so).
func ParseRemovedPackages(body []byte) ([]RemovedExtension, error) {
	idCol, dateCol, typeCol := -1, -1, -1
	var out []RemovedExtension
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "|") {
			continue
		}
		cells := tableRow(line)
		if idCol < 0 {
			for i, h := range cells {
				switch h {
				case "Extension Identifier":
					idCol = i
				case "Removal Date":
					dateCol = i
				case "Type":
					typeCol = i
				}
			}
			if idCol < 0 || dateCol < 0 || typeCol < 0 {
				idCol, dateCol, typeCol = -1, -1, -1 // not the header: keep looking
			}
			continue
		}
		if tableSeparator(cells) || idCol >= len(cells) || cells[idCol] == "" {
			continue
		}
		var c cleaner
		r := RemovedExtension{ID: strings.ToLower(c.clean(cells[idCol]))}
		if dateCol < len(cells) {
			r.Date = c.clean(cells[dateCol])
		}
		if typeCol < len(cells) {
			r.Type = c.clean(cells[typeCol])
		}
		r.Malicious = removalMalicious(r.Type)
		out = append(out, r)
	}
	if err := sc.Err(); err != nil {
		return nil, errors.New("removed packages: a line is too long")
	}
	if idCol < 0 {
		return nil, errors.New("removed packages: no table with Extension Identifier, Removal Date and Type")
	}
	return out, nil
}

func tableRow(line string) []string {
	parts := strings.Split(strings.TrimSuffix(strings.TrimPrefix(line, "|"), "|"), "|")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

func tableSeparator(cells []string) bool {
	for _, c := range cells {
		if strings.Trim(c, "-: ") != "" {
			return false
		}
	}
	return true
}

// removalMalicious: any part of the removal type, split at "," and "/", is malware, typo-squatting
// or impersonation (Question 11), or "potentially malicious" (Question 27).
func removalMalicious(t string) bool {
	for _, part := range strings.FieldsFunc(t, func(r rune) bool { return r == ',' || r == '/' }) {
		switch strings.ToLower(strings.TrimSpace(part)) {
		case "malware", "typo-squatting", "impersonation", "potentially malicious":
			return true
		}
	}
	return false
}

var extensionID = regexp.MustCompile(`^[a-p]{32}$`)

// ParseExtensionList reads a malicious-extension list (CSV with a header row) for the IDs in
// idColumn. A UTF-8 byte-order mark is stripped. A value that is not a Chrome extension ID is
// counted in bad; a missing column is an error, never an empty list.
func ParseExtensionList(body []byte, idColumn string) (ids map[string]bool, bad int, err error) {
	r := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(body, []byte{0xEF, 0xBB, 0xBF}))) // a UTF-8 BOM
	r.FieldsPerRecord = -1
	col := -1
	ids = map[string]bool{}
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, 0, errors.New("extension list: not CSV")
		}
		if col < 0 {
			for i, h := range rec {
				if strings.TrimSpace(h) == idColumn {
					col = i
				}
			}
			if col < 0 {
				return nil, 0, fmt.Errorf("extension list: no column %q", idColumn)
			}
			continue
		}
		if col >= len(rec) {
			bad++
			continue
		}
		id := strings.ToLower(strings.TrimSpace(rec[col]))
		if !extensionID.MatchString(id) {
			bad++
			continue
		}
		ids[id] = true
	}
	if col < 0 {
		return nil, 0, fmt.Errorf("extension list: no column %q", idColumn)
	}
	return ids, bad, nil
}
