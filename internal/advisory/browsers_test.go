package advisory

import (
	"testing"
)

func TestParseChromeReleasesRefusesMixedBuilds(t *testing.T) {
	feed := `<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>Stable Channel Update for Desktop</title><published>2026-10-01T00:00:00Z</published>
	<content type="html">updated to 155.0.8059.84 for Windows and 154.0.7999.1 for Linux. CVE-2026-1234</content></entry></feed>`
	rs, bad, err := ParseChromeReleases([]byte(feed))
	if err != nil || bad != 1 || len(rs) != 0 {
		t.Fatalf("two builds in one post must not be guessed at: %+v bad %d err %v", rs, bad, err)
	}
}

func TestBraveVersionAndChromium(t *testing.T) {
	if v, ok := BraveVersion("155.1.97.57"); !ok || v != "1.97.57" {
		t.Fatalf("%q %v", v, ok)
	}
	if _, ok := BraveVersion("1.97"); ok {
		t.Fatal("two parts is not a Brave version")
	}
	rs := []BraveRelease{{"1.97.58", ""}, {"1.97.57", "155.0.8059.80"}, {"1.97.56", "155.0.8059.40"}}
	for _, c := range []struct {
		v, want string
		ok      bool
	}{{"1.97.57", "155.0.8059.80", true}, {"1.97.58", "155.0.8059.80", true}, {"1.97.50", "", false}} {
		if got, ok := BraveChromium(rs, c.v); got != c.want || ok != c.ok {
			t.Errorf("%s: %q %v", c.v, got, ok)
		}
	}
}
