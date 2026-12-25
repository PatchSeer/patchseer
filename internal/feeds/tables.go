package feeds

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// ParseCSV reads a CSV body. With cfg.Header the first row names the columns; without it, cfg.ID
// and cfg.Date are 0-based column indexes. A leading UTF-8 BOM is stripped.
func ParseCSV(body []byte, cfg Config, fetched time.Time) ([]Item, error) {
	r := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(body, utf8BOM)))
	r.FieldsPerRecord = -1
	r.ReuseRecord = true
	idCol, dateCol := -1, -1
	if !cfg.Header {
		var err error
		if idCol, err = strconv.Atoi(cfg.ID); err != nil {
			return nil, fmt.Errorf("csv: id column %q is not an index", cfg.ID)
		}
		if cfg.Date != "" {
			if dateCol, err = strconv.Atoi(cfg.Date); err != nil {
				return nil, fmt.Errorf("csv: date column %q is not an index", cfg.Date)
			}
		}
	}
	var items []Item
	first := cfg.Header
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("csv: %w", err)
		}
		if first {
			first = false
			for i, name := range rec {
				name = strings.TrimSpace(name)
				if name == cfg.ID {
					idCol = i
				}
				if cfg.Date != "" && name == cfg.Date {
					dateCol = i
				}
			}
			if idCol < 0 {
				return nil, fmt.Errorf("csv: no column %q", cfg.ID)
			}
			if cfg.Date != "" && dateCol < 0 {
				return nil, fmt.Errorf("csv: no column %q", cfg.Date)
			}
			continue
		}
		if idCol >= len(rec) || strings.TrimSpace(rec[idCol]) == "" {
			continue
		}
		date := ""
		if dateCol >= 0 && dateCol < len(rec) {
			date = rec[dateCol]
		}
		items = append(items, newItem(rec[idCol], "", "", date, fetched))
	}
	return items, nil
}

// ParseMarkdownTable reads the first Markdown table in body: its first row names the columns.
func ParseMarkdownTable(body []byte, cfg Config, fetched time.Time) ([]Item, error) {
	idCol, dateCol := -1, -1
	header := false
	var items []Item
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "|") {
			continue
		}
		cells := splitRow(line)
		if !header {
			header = true
			for i, h := range cells {
				if h == cfg.ID {
					idCol = i
				}
				if cfg.Date != "" && h == cfg.Date {
					dateCol = i
				}
			}
			if idCol < 0 {
				return nil, fmt.Errorf("table: no column %q", cfg.ID)
			}
			if cfg.Date != "" && dateCol < 0 {
				return nil, fmt.Errorf("table: no column %q", cfg.Date)
			}
			continue
		}
		if isSeparator(cells) || idCol >= len(cells) || cells[idCol] == "" {
			continue
		}
		date := ""
		if dateCol >= 0 && dateCol < len(cells) {
			date = cells[dateCol]
		}
		items = append(items, newItem(cells[idCol], "", "", date, fetched))
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("table: %w", err)
	}
	if !header {
		return nil, errors.New("table: no table found")
	}
	return items, nil
}

func splitRow(line string) []string {
	line = strings.TrimSuffix(strings.TrimPrefix(line, "|"), "|")
	parts := strings.Split(line, "|")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

func isSeparator(cells []string) bool {
	for _, c := range cells {
		if strings.Trim(c, "-: ") != "" {
			return false
		}
	}
	return true
}
