package feeds

import (
	"strings"
	"testing"
)

// Milestone 2 review minor c: clean() threw textsafe.Clean's flag away, so an item that lost hidden
// characters looked exactly like one that never had any. The flag must survive into the item.
func TestParseXMLFlagsHiddenText(t *testing.T) {
	tag := string(rune(0xE0041))
	zw := string(rune(0x200B))
	body := `<rss><channel>` +
		`<item><title>Hello` + tag + `</title><guid>g1</guid></item>` +
		`<item><title>Plain</title><guid>g2</guid><link>https://example.com/plain</link></item>` +
		`<item><title>Link only</title><guid>g3</guid><link>https://example.com/a` + zw + `b</link></item>` +
		`</channel></rss>`
	items, err := ParseXML([]byte(body), fetched)
	if err != nil || len(items) != 3 {
		t.Fatalf("%d items, err %v; want 3", len(items), err)
	}
	if !items[0].HiddenText || items[1].HiddenText || !items[2].HiddenText {
		t.Fatalf("hidden_text = %v, %v, %v; want true, false, true",
			items[0].HiddenText, items[1].HiddenText, items[2].HiddenText)
	}
	if items[0].Title != "Hello" || strings.ContainsRune(items[0].Title, 0xE0041) {
		t.Fatalf("stored title %q still carries the tag character", items[0].Title)
	}
	if items[2].Link != "https://example.com/ab" {
		t.Fatalf("stored link %q still carries the zero-width space", items[2].Link)
	}
}

func TestParsePatternFlagsHiddenText(t *testing.T) {
	bidi := string(rune(0x202E))
	body := []byte("id=SMR-1 id=SMR-" + bidi + "2 ")
	items, err := ParsePattern(body, Config{Match: `id=(SMR-[^ ]+)`}, fetched)
	if err != nil || len(items) != 2 {
		t.Fatalf("%d items, err %v; want 2", len(items), err)
	}
	if items[0].HiddenText || !items[1].HiddenText {
		t.Fatalf("hidden_text = %v, %v; want false, true", items[0].HiddenText, items[1].HiddenText)
	}
	if items[1].ID != "SMR-2" {
		t.Fatalf("stored ID %q still carries the bidi override", items[1].ID)
	}
}
