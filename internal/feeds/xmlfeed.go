package feeds

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

type rssItem struct {
	Title       string `xml:"title"`
	Link        string `xml:"link"`
	GUID        string `xml:"guid"`
	PubDate     string `xml:"pubDate"`
	DCDate      string `xml:"http://purl.org/dc/elements/1.1/ date"`
	Description string `xml:"description"`
}

type atomEntry struct {
	Title     string `xml:"title"`
	ID        string `xml:"id"`
	Published string `xml:"published"`
	Updated   string `xml:"updated"`
	Content   string `xml:"content"`
	Summary   string `xml:"summary"`
	Links     []struct {
		Href string `xml:"href,attr"`
		Rel  string `xml:"rel,attr"`
	} `xml:"link"`
}

// ParseXML reads RSS 2.0, RSS 1.0 (RDF) or Atom, chosen by the ROOT element, never by the URL or
// Content-Type: The Register serves RSS from a .atom address (probe 2026-10-15). A document whose
// root is not a feed is an error, so an HTML error page can never pass as "0 items".
func ParseXML(body []byte, fetched time.Time) ([]Item, error) {
	d := xml.NewDecoder(bytes.NewReader(body))
	d.Entity = xml.HTMLEntity
	d.CharsetReader = func(label string, r io.Reader) (io.Reader, error) {
		switch strings.ToLower(label) {
		case "utf-8", "utf8", "us-ascii":
			return r, nil
		}
		return nil, fmt.Errorf("unsupported charset %q", clean(label))
	}
	root := ""
	var items []Item
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("xml: %w", err)
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if root == "" {
			root = se.Name.Local
			if root != "rss" && root != "RDF" && root != "feed" {
				return nil, fmt.Errorf("not a feed: root element <%s>", clean(root))
			}
			continue
		}
		switch {
		case root != "feed" && se.Name.Local == "item":
			var it rssItem
			if err := d.DecodeElement(&it, &se); err != nil {
				return nil, fmt.Errorf("rss item: %w", err)
			}
			date := it.PubDate
			if strings.TrimSpace(date) == "" {
				date = it.DCDate
			}
			items = append(items, newItem(firstNonEmpty(it.GUID, it.Link, it.Title), it.Title, it.Link, date, fetched).withSummary(it.Description))
		case root == "feed" && se.Name.Local == "entry":
			var e atomEntry
			if err := d.DecodeElement(&e, &se); err != nil {
				return nil, fmt.Errorf("atom entry: %w", err)
			}
			link := ""
			for _, l := range e.Links {
				if l.Rel == "" || l.Rel == "alternate" {
					link = l.Href
					break
				}
			}
			date := e.Published
			if strings.TrimSpace(date) == "" {
				date = e.Updated
			}
			items = append(items, newItem(firstNonEmpty(e.ID, link, e.Title), e.Title, link, date, fetched).withSummary(firstNonEmpty(e.Content, e.Summary)))
		}
	}
	if root == "" {
		return nil, errors.New("empty document")
	}
	return items, nil
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}
