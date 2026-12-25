package records

import (
	"net/url"
	"strings"
	"testing"
)

func TestUpdateCheckURLs(t *testing.T) {
	a, b := strings.Repeat("a", 32), strings.Repeat("b", 32)
	urls, refused := UpdateCheckURLs([]string{b, a, "not-an-id", strings.Repeat("z", 32)}, "155")
	want := updateCheckBase + "?response=updatecheck&acceptformat=crx3&prodversion=155.0.0.0&x=id%3D" + a + "%26uc&x=id%3D" + b + "%26uc"
	if len(urls) != 1 || urls[0] != want || refused != 2 {
		t.Fatalf("%v refused %d", urls, refused)
	}
	u, _ := url.Parse(urls[0])
	for k := range u.Query() {
		if k != "response" && k != "acceptformat" && k != "prodversion" && k != "x" {
			t.Fatalf("unexpected parameter %s: nothing but the IDs leaves", k)
		}
	}
	var many []string
	for i := 0; i < 30; i++ {
		many = append(many, strings.Repeat(string(rune('a'+i%16)), 31)+string(rune('a'+i/16)))
	}
	if urls, _ := UpdateCheckURLs(many, "x"); len(urls) != 2 || !strings.Contains(urls[0], "prodversion="+defaultChromeMajor+".0.0.0") {
		t.Fatalf("%d URLs: %v", len(urls), urls)
	}
}
