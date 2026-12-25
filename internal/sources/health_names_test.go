package sources

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/feeds"
	"github.com/patchseer/patchseer/internal/fetch"
)

// An undated page source (html_diff): its items carry no date, so "quiet" is measured from the
// last time its set of item IDs changed.
var smrLike = Source{ID: "smr-like", URL: "https://security.example.com/bulletins", Type: "html_diff",
	Role: "notice", FetchEveryHours: 24, CadenceDays: 1, MinItems: 2,
	Parse: feeds.Config{Match: `id=([A-Z]+-[0-9]+)`}}

// twoRuns fetches smrLike at t0 (body1) and four days later (body2), carrying run 1's health over.
func twoRuns(t *testing.T, body1, body2 string) Health {
	t.Helper()
	f := &fakeGet{answers: []func() (*fetch.Response, error){ok([]byte(body1), "", "")}}
	outs, _ := Collect(context.Background(), []Source{smrLike}, nil, deps(f, nil))
	if outs[0].Health.State != OK || !outs[0].Health.ChangedAt.Equal(t0) {
		t.Fatalf("run 1: %+v", outs[0].Health)
	}
	later := t0.Add(4 * 24 * time.Hour)
	f = &fakeGet{answers: []func() (*fetch.Response, error){ok([]byte(body2), "", "")}}
	d := deps(f, nil)
	d.Now = func() time.Time { return later }
	outs, _ = Collect(context.Background(), []Source{smrLike}, map[string]Health{smrLike.ID: outs[0].Health}, d)
	if outs[0].Health.State != OK {
		t.Fatalf("run 2: %+v", outs[0].Health)
	}
	return outs[0].Health
}

// Milestone 2 review minor b: the whole body was hashed, so a page that differs on every request
// (a nonce, a timestamp) "changed" every run and never went quiet.
func TestUndatedPageThatVariesPerRequestGoesQuiet(t *testing.T) {
	for _, body2 := range []string{
		"nonce=222 id=SMR-1 id=SMR-2", // same IDs, different bytes
		"nonce=333 id=SMR-2 id=SMR-1", // same IDs, other order
	} {
		h := twoRuns(t, "nonce=111 id=SMR-1 id=SMR-2", body2)
		if !h.ChangedAt.Equal(t0) || !h.Quiet {
			t.Fatalf("%q: changed_at %v, quiet %v; want %v, true", body2, h.ChangedAt, h.Quiet, t0)
		}
	}
}

func TestUndatedNewIDMovesChangedAt(t *testing.T) {
	h := twoRuns(t, "nonce=111 id=SMR-1 id=SMR-2", "nonce=222 id=SMR-1 id=SMR-2 id=SMR-3")
	if want := t0.Add(4 * 24 * time.Hour); !h.ChangedAt.Equal(want) || h.Quiet {
		t.Fatalf("a new ID: changed_at %v, quiet %v; want %v, false", h.ChangedAt, h.Quiet, want)
	}
}

const challengeDetail = "HTTP 200 challenge page: refuses an honest client (never bypassed)"

// Milestone 2 review minor d: a bot challenge served with HTTP 200 was named "unreadable" (a parse
// failure or too few items), hiding that the site refuses an honest client.
func TestChallengePageWith200IsBotWall(t *testing.T) {
	page := `<!DOCTYPE html><html><head><title>Just a moment...</title></head><body></body></html>`
	challenge := func() (*fetch.Response, error) {
		return resp(200, map[string]string{"cf-mitigated": "challenge"}, page), nil
	}
	// bleeping (rss): the page does not parse. smrLike (html_diff): it parses with 0 items.
	for _, s := range []Source{bleeping, smrLike} {
		f := &fakeGet{answers: []func() (*fetch.Response, error){challenge}}
		outs, sum := Collect(context.Background(), []Source{s}, nil, deps(f, nil))
		h := outs[0].Health
		if h.State != BotWall || h.FailStreak != 1 || h.Detail != challengeDetail || sum.Examined != 0 {
			t.Fatalf("%s: health = %+v", s.ID, h)
		}
	}
}

// The challenge test never runs on a 200 that parsed fine: security news says "captcha".
func TestFeedMentioningCaptchaStaysOK(t *testing.T) {
	feed := `<rss><channel>` +
		`<item><title>CAPTCHA bypass lets bots in</title><guid>c1</guid><pubDate>Thu, 15 Oct 2026 20:25:04 GMT</pubDate></item>` +
		`<item><title>Just a moment: another CAPTCHA bypass</title><guid>c2</guid><pubDate>Thu, 15 Oct 2026 21:25:04 GMT</pubDate></item>` +
		`</channel></rss>`
	s := bleeping
	s.MinItems = 1
	f := &fakeGet{answers: []func() (*fetch.Response, error){ok([]byte(feed), "", "")}}
	outs, sum := Collect(context.Background(), []Source{s}, nil, deps(f, nil))
	if outs[0].Health.State != OK || sum.Examined != 1 || outs[0].Health.Items != 2 {
		t.Fatalf("health = %+v", outs[0].Health)
	}
}

func publicIP(context.Context, string) ([]net.IP, error) {
	return []net.IP{net.ParseIP("104.16.1.1")}, nil
}

// Portability P07: the advice named one VPN product; any PC may have a different filter.
func TestDNSFilteredAdviceIsGeneric(t *testing.T) {
	dnsErr := &net.DNSError{Err: "no such host", Name: "feeds.example.com", IsNotFound: true}
	st, detail := classifyFetchError(context.Background(), "feeds.example.com", dnsErr, publicIP)
	low := strings.ToLower(detail)
	if st != DNSFiltered || !strings.Contains(detail, "allow feeds.example.com in that filter") ||
		strings.Contains(low, "proton") || strings.Contains(low, "netshield") {
		t.Fatalf("%s: %q", st, detail)
	}
}

// Portability P26: when 1.1.1.1 itself cannot be asked (UDP port 53 blocked), the detail says so
// instead of claiming the name does not exist. An NXDOMAIN answer from 1.1.1.1 is an answer.
func TestUnresolvedNameSaysWhen1111CouldNotBeAsked(t *testing.T) {
	host := "feeds.example.com"
	dnsErr := &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	blocked := func(context.Context, string) ([]net.IP, error) {
		return nil, &net.DNSError{Err: "i/o timeout", Name: host, Server: "1.1.1.1:53", IsTimeout: true}
	}
	nxdomain := func(context.Context, string) ([]net.IP, error) {
		return nil, &net.DNSError{Err: "no such host", Name: host, Server: "1.1.1.1:53", IsNotFound: true}
	}
	if st, detail := classifyFetchError(context.Background(), host, dnsErr, blocked); st != Unreachable ||
		detail != "the name does not resolve here, and 1.1.1.1 could not be asked" {
		t.Fatalf("1.1.1.1 unreachable: %s %q", st, detail)
	}
	if st, detail := classifyFetchError(context.Background(), host, dnsErr, nxdomain); st != Unreachable ||
		detail != "the name does not resolve" {
		t.Fatalf("1.1.1.1 answered NXDOMAIN: %s %q", st, detail)
	}
}
