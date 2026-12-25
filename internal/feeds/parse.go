package feeds

import (
	"fmt"
	"time"
)

// Types are the source types milestone 2 can parse. osv_api and extension_check (spec §5.1) query
// with the inventory and arrive in milestone 3; markdown_table is added (see Deviations).
var Types = map[string]bool{
	"rss": true, "atom": true, "json": true, "github_advisories": true, "github_dir_diff": true,
	"csv": true, "csaf_changes": true, "markdown_table": true, "html_diff": true, "dir_listing_diff": true,
}

// Parse turns a body into items according to the source's type and parse settings.
func Parse(kind string, body []byte, cfg Config, fetched time.Time) ([]Item, error) {
	switch kind {
	case "rss", "atom":
		return ParseXML(body, fetched)
	case "json", "github_advisories", "github_dir_diff":
		return ParseJSON(body, cfg, fetched)
	case "csv", "csaf_changes":
		return ParseCSV(body, cfg, fetched)
	case "markdown_table":
		return ParseMarkdownTable(body, cfg, fetched)
	case "html_diff", "dir_listing_diff":
		return ParsePattern(body, cfg, fetched)
	}
	return nil, fmt.Errorf("no parser for type %q", kind)
}
