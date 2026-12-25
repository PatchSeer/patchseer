// Package feeds turns fetched bytes into items (spec §5). It never touches the network, and every
// string it keeps passes through textsafe.Clean (spec §7.2).
package feeds

import (
	"strings"
	"time"

	"github.com/patchseer/patchseer/internal/textsafe"
)

// Item is one entry of a source: a feed post, a list row, a page link.
type Item struct {
	ID        string    `json:"id"`
	Title     string    `json:"title,omitempty"`
	Link      string    `json:"link,omitempty"`
	Published time.Time `json:"published"`
	// Dated is false when the source gave no usable date: Published is then the fetch time, and
	// the item never counts as evidence that the source is alive (spec §3.4, §5.5 "quiet").
	Dated bool `json:"dated"`
	// HiddenText is true when textsafe.Clean removed something from the ID, title, link or summary:
	// the stored text is clean, and this says it was not clean when it arrived (spec §7.2).
	HiddenText bool `json:"hidden_text,omitempty"`
	// Summary is the item's description or content, cleaned and cut to 1,000 runes: a product feed's
	// notes (milestone 3c reads "security" in them; milestone 4's mentions reuse it).
	Summary string `json:"summary,omitempty"`
}

// summaryMax is how much of an item's description or content is kept.
const summaryMax = 1000

// withSummary sets the item's summary from raw text, cleaned and cut.
func (it Item) withSummary(raw string) Item {
	s, hidden := cleanFlag(raw)
	if r := []rune(s); len(r) > summaryMax {
		s = string(r[:summaryMax])
	}
	it.Summary, it.HiddenText = s, it.HiddenText || hidden
	return it
}

// Config says where the items are in a source's body. Which fields matter depends on the type:
// JSON uses Items, ID, Date; CSV uses Header, ID, Date; Markdown tables use ID, Date; pages use Match.
type Config struct {
	Items  string `json:"items,omitempty"`
	ID     string `json:"id,omitempty"`
	Date   string `json:"date,omitempty"`
	Header bool   `json:"header,omitempty"`
	Match  string `json:"match,omitempty"`
}

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// clean is for text that goes into an error message, where the flag has nowhere to go.
func clean(s string) string {
	c, _ := cleanFlag(s)
	return c
}

func cleanFlag(s string) (string, bool) {
	return textsafe.Clean(strings.TrimSpace(s))
}

// newItem is the only constructor: every parser builds its items here, so every item carries the flag.
func newItem(id, title, link, rawDate string, fetched time.Time) Item {
	t, ok := ParseDate(rawDate, fetched)
	cid, h1 := cleanFlag(id)
	ctitle, h2 := cleanFlag(title)
	clink, h3 := cleanFlag(link)
	return Item{ID: cid, Title: ctitle, Link: clink, Published: t, Dated: ok, HiddenText: h1 || h2 || h3}
}
