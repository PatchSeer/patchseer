package sources

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/patchseer/patchseer/internal/fetch"
	"github.com/patchseer/patchseer/internal/textsafe"
)

// State is a source's health after one fetch (spec §5.5, plus http_error, unreachable, refused).
type State string

const (
	OK          State = "ok"
	NotModified State = "not_modified"
	Moved       State = "moved"
	DNSFiltered State = "dns_filtered"
	BotWall     State = "bot_wall"
	RateLimited State = "rate_limited"
	Dead        State = "dead"
	HTTPError   State = "http_error"
	Timeout     State = "timeout"
	Unreachable State = "unreachable"
	Refused     State = "refused"
	Unreadable  State = "unreadable"
)

// Examined means fetched (or validly not-modified) and parsed with at least min_items (spec §5.5).
// Attempted-but-failed never counts.
func (s State) Examined() bool { return s == OK || s == NotModified || s == Moved }

// Health is what the scanner remembers about one source between runs (spec §3.4).
type Health struct {
	State          State                `json:"state"`
	Detail         string               `json:"detail,omitempty"`
	Quiet          bool                 `json:"quiet,omitempty"`
	Proto          string               `json:"proto,omitempty"`
	LastAttempt    time.Time            `json:"last_attempt"`
	LastSuccess    time.Time            `json:"last_success,omitempty"`
	FailStreak     int                  `json:"fail_streak"`
	NotFoundStreak int                  `json:"not_found_streak,omitempty"`
	ETag           string               `json:"etag,omitempty"`
	LastModified   string               `json:"last_modified,omitempty"`
	Cursor         time.Time            `json:"cursor,omitempty"`       // newest dated item already seen
	NewestItem     time.Time            `json:"newest_item,omitempty"`  // newest dated item ever seen
	ChangedAt      time.Time            `json:"changed_at,omitempty"`   // last time the set of item IDs changed
	ItemsSHA256    string               `json:"items_sha256,omitempty"` // SHA-256 of the sorted item IDs
	Items          int                  `json:"items"`
	GapNote        string               `json:"gap_note,omitempty"`
	MovedTo        string               `json:"moved_to,omitempty"`
	Repos          map[string]time.Time `json:"repos,omitempty"` // GitHub rotation: repo -> last checked
	StaleRepos     int                  `json:"stale_repos,omitempty"`
	// Since is when the GitHub rotation was first tried: a repo never yet reached is stale only once
	// the rotation has run for 48 hours (a first run that stops at the budget reserve is not an outage).
	Since time.Time `json:"since,omitempty"`
}

func cleanText(s string) string {
	c, _ := textsafe.Clean(s)
	return c
}

func classifyResponse(res *fetch.Response) (State, string) {
	switch {
	case res.Status == http.StatusOK:
		return OK, ""
	case res.Status == http.StatusNotModified:
		return NotModified, ""
	case res.Status == http.StatusTooManyRequests:
		return RateLimited, "HTTP 429"
	case res.Status == http.StatusForbidden && res.Header.Get("X-RateLimit-Remaining") == "0":
		return RateLimited, "rate limit used up (HTTP 403)"
	case res.Status == http.StatusUnauthorized, res.Status == http.StatusForbidden,
		res.Status == http.StatusServiceUnavailable && challenge(res):
		return BotWall, fmt.Sprintf("HTTP %d: refuses an honest client (never bypassed)", res.Status)
	}
	return HTTPError, fmt.Sprintf("HTTP %d", res.Status)
}

func challenge(res *fetch.Response) bool {
	low := bytes.ToLower(res.Body)
	return res.Header.Get("cf-mitigated") == "challenge" ||
		bytes.Contains(low, []byte("just a moment")) || bytes.Contains(low, []byte("captcha"))
}

// classifyFetchError names why there was no response. resolve (1.1.1.1) is used ONLY to tell a
// DNS-filtered host from a dead one; nothing ever connects to what it returns (spec §2.3 item 3).
func classifyFetchError(ctx context.Context, host string, err error, resolve func(context.Context, string) ([]net.IP, error)) (State, string) {
	var dnsErr *net.DNSError
	var netErr net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &netErr) && netErr.Timeout():
		return Timeout, "no answer within the time limit"
	case errors.Is(err, fetch.ErrTooLarge):
		return Unreadable, "response over 64 MB decompressed"
	case errors.Is(err, fetch.ErrNotHTTPS):
		return Refused, "redirected to plain http"
	case errors.Is(err, fetch.ErrRedirectHost):
		return Refused, "redirected to a host not listed in redirect_hosts"
	case errors.As(err, &dnsErr) || errors.Is(err, fetch.ErrBlockedAddress):
		ips, rerr := resolve(ctx, host)
		if rerr == nil && anyPublic(ips) {
			return DNSFiltered, "blocked by this computer's DNS (a VPN, antivirus or network filter) but resolves via 1.1.1.1: allow " + cleanText(host) + " in that filter"
		}
		if errors.Is(err, fetch.ErrBlockedAddress) {
			return Refused, "resolves to a private or special address"
		}
		// An NXDOMAIN from 1.1.1.1 is an answer; any other error means 1.1.1.1 was never reached
		// (its DNS-over-HTTPS request failed, say), so nothing is known beyond this computer's own DNS.
		var answer *net.DNSError
		if rerr != nil && !(errors.As(rerr, &answer) && answer.IsNotFound) {
			return Unreachable, "the name does not resolve here, and 1.1.1.1 could not be asked"
		}
		return Unreachable, "the name does not resolve"
	}
	return Unreachable, "connection failed"
}

func anyPublic(ips []net.IP) bool {
	for _, ip := range ips {
		if !fetch.IsBlocked(ip) {
			return true
		}
	}
	return false
}
