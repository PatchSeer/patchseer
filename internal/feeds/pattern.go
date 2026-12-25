package feeds

import (
	"errors"
	"fmt"
	"regexp"
	"time"
)

// ParsePattern finds items in a page that is not a feed (bulletin overviews, a message-center page,
// a directory listing): every match of cfg.Match, its first group as the ID, repeats dropped. Such
// items carry no date; a change in the set of IDs is the news (spec §5.1 html_diff,
// dir_listing_diff). Standard library only: no HTML parser module (see Deviations).
func ParsePattern(body []byte, cfg Config, fetched time.Time) ([]Item, error) {
	re, err := regexp.Compile(cfg.Match)
	if err != nil {
		return nil, fmt.Errorf("pattern: %w", err)
	}
	if re.NumSubexp() < 1 {
		return nil, errors.New("pattern: needs one capture group")
	}
	seen := map[string]bool{}
	var items []Item
	for _, m := range re.FindAllSubmatch(body, -1) {
		id := string(m[1])
		if seen[id] {
			continue
		}
		seen[id] = true
		items = append(items, newItem(id, "", "", "", fetched))
	}
	return items, nil
}
