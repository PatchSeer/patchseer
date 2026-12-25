package sources

import (
	"context"
	"errors"
	"net"
	"net/http"
	"testing"

	"github.com/patchseer/patchseer/internal/fetch"
)

func resp(status int, hdr map[string]string, body string) *fetch.Response {
	h := http.Header{}
	for k, v := range hdr {
		h.Set(k, v)
	}
	return &fetch.Response{Status: status, Header: h, Body: []byte(body)}
}

func TestClassifyResponse(t *testing.T) {
	cases := []struct {
		r    *fetch.Response
		want State
	}{
		{resp(200, nil, "x"), OK},
		{resp(304, nil, ""), NotModified},
		{resp(429, nil, ""), RateLimited},
		{resp(403, map[string]string{"X-RateLimit-Remaining": "0"}, ""), RateLimited}, // GitHub
		{resp(403, nil, "Forbidden"), BotWall},
		{resp(401, nil, ""), BotWall},
		{resp(503, map[string]string{"cf-mitigated": "challenge"}, ""), BotWall},
		{resp(503, nil, "<title>Just a moment...</title>"), BotWall},
		{resp(503, nil, "maintenance"), HTTPError},
		{resp(404, nil, ""), HTTPError},
		{resp(500, nil, ""), HTTPError},
	}
	for _, c := range cases {
		if got, _ := classifyResponse(c.r); got != c.want {
			t.Errorf("status %d: %s, want %s", c.r.Status, got, c.want)
		}
	}
}

func TestClassifyFetchError(t *testing.T) {
	public := func(context.Context, string) ([]net.IP, error) { return []net.IP{net.ParseIP("104.16.1.1")}, nil }
	private := func(context.Context, string) ([]net.IP, error) { return []net.IP{net.ParseIP("10.0.0.1")}, nil }
	nothing := func(context.Context, string) ([]net.IP, error) { return nil, errors.New("no such host") }
	dnsErr := &net.DNSError{Err: "no such host", Name: "example.com", IsNotFound: true}
	cases := []struct {
		name    string
		err     error
		resolve func(context.Context, string) ([]net.IP, error)
		want    State
	}{
		{"filtered by NetShield (no answer)", dnsErr, public, DNSFiltered},
		{"filtered by NetShield (0.0.0.0)", fetch.ErrBlockedAddress, public, DNSFiltered},
		{"gone everywhere", dnsErr, nothing, Unreachable},
		{"resolves inward", fetch.ErrBlockedAddress, private, Refused},
		{"timeout", context.DeadlineExceeded, nothing, Timeout},
		{"too large", fetch.ErrTooLarge, nothing, Unreadable},
		{"http redirect", fetch.ErrNotHTTPS, nothing, Refused},
		{"other host", fetch.ErrRedirectHost, nothing, Refused},
		{"reset", errors.New("connection reset by peer"), nothing, Unreachable},
	}
	for _, c := range cases {
		if got, _ := classifyFetchError(context.Background(), "example.com", c.err, c.resolve); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

func TestExamined(t *testing.T) {
	for _, s := range []State{OK, NotModified, Moved} {
		if !s.Examined() {
			t.Errorf("%s must count as examined", s)
		}
	}
	for _, s := range []State{DNSFiltered, BotWall, RateLimited, Dead, HTTPError, Timeout, Unreachable, Refused, Unreadable} {
		if s.Examined() {
			t.Errorf("%s must never count as examined (spec §5.5)", s)
		}
	}
}
