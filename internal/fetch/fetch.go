// Package fetch is the scanner's only HTTP client (spec §5.4): honest User-Agent, HTTP/2 when the
// server offers it, https only, no private addresses, a cap on DECOMPRESSED size, time limits.
package fetch

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const (
	UserAgent     = "PatchSeer/0.2 (personal feed reader; +https://github.com/patchseer)"
	MaxBody       = 64 << 20
	headerTimeout = 20 * time.Second
	downloadLimit = 120 * time.Second
	maxRedirects  = 5
)

var (
	ErrTooLarge       = errors.New("response exceeds 64 MB decompressed")
	ErrBlockedAddress = errors.New("refused: private, loopback or special address")
	ErrNotHTTPS       = errors.New("refused: not https")
	ErrRedirectHost   = errors.New("refused: redirect to another host")
	ErrContentType    = errors.New("refused: content type not allowed")
)

type Request struct {
	URL           string
	ETag          string // sent back byte for byte, never normalised
	LastModified  string
	RedirectHosts []string // hosts besides the source's own that a redirect may go to
}

type Response struct {
	Status       int
	Proto        string // "HTTP/2.0" or "HTTP/1.1"
	FinalURL     string
	MovedTo      string // the first permanent (301/308) redirect target, if any
	Body         []byte // decompressed; nil for 304
	ETag         string
	LastModified string
	Header       http.Header
}

type Client struct {
	hc *http.Client
	// allowLoopback lets this package's tests reach httptest servers. Production never sets it.
	allowLoopback bool
}

func New() *Client {
	c := &Client{}
	c.hc = &http.Client{Transport: c.transport(nil)}
	return c
}

func (c *Client) transport(tlsConf *tls.Config) *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.ForceAttemptHTTP2 = true  // a customised transport must ask for HTTP/2 explicitly (spec §5.4)
	t.DisableCompression = true // gzip is requested and decoded here, so the cap counts decoded bytes
	t.TLSHandshakeTimeout = headerTimeout
	t.ResponseHeaderTimeout = headerTimeout
	t.DialContext = (&net.Dialer{Timeout: headerTimeout, Control: c.guard}).DialContext
	if tlsConf != nil {
		t.TLSClientConfig = tlsConf
	}
	return t
}

// guard runs after DNS resolution, on the address actually being dialled.
func (c *Client) guard(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return ErrBlockedAddress
	}
	if c.allowLoopback && ip.IsLoopback() {
		return nil
	}
	if IsBlocked(ip) {
		return fmt.Errorf("%w (%s)", ErrBlockedAddress, ip)
	}
	return nil
}

var cgnat = &net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}

// IsBlocked reports addresses the scanner never connects to.
func IsBlocked(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || cgnat.Contains(ip)
}

func (c *Client) Get(ctx context.Context, r Request) (*Response, error) {
	u, err := url.Parse(r.URL)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" {
		return nil, ErrNotHTTPS
	}
	if net.ParseIP(u.Hostname()) != nil {
		return nil, ErrBlockedAddress
	}
	ctx, cancel := context.WithTimeout(ctx, downloadLimit)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.URL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept-Encoding", "gzip")
	if r.ETag != "" {
		req.Header.Set("If-None-Match", r.ETag)
	}
	if r.LastModified != "" {
		req.Header.Set("If-Modified-Since", r.LastModified)
	}
	res := &Response{}
	hc := *c.hc
	hc.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		if len(via) > maxRedirects {
			return errors.New("too many redirects")
		}
		if next.URL.Scheme != "https" {
			return ErrNotHTTPS
		}
		if !hostAllowed(next.URL.Hostname(), u.Hostname(), r.RedirectHosts) {
			return ErrRedirectHost
		}
		if res.MovedTo == "" && next.Response != nil &&
			(next.Response.StatusCode == http.StatusMovedPermanently || next.Response.StatusCode == http.StatusPermanentRedirect) {
			res.MovedTo = next.URL.String()
		}
		next.Header.Set("User-Agent", UserAgent)
		return nil
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	res.Status, res.Proto, res.Header = resp.StatusCode, resp.Proto, resp.Header
	res.FinalURL = resp.Request.URL.String()
	res.ETag, res.LastModified = resp.Header.Get("ETag"), resp.Header.Get("Last-Modified")
	if resp.StatusCode == http.StatusNotModified {
		return res, nil
	}
	b, err := readBody(resp)
	if err != nil {
		return res, err
	}
	res.Body = b
	return res, nil
}

// readBody decodes gzip itself, so the 64 MB cap counts DECOMPRESSED bytes. An empty gzip body is
// nil.
func readBody(resp *http.Response) ([]byte, error) {
	var body io.Reader = resp.Body
	switch enc := strings.ToLower(resp.Header.Get("Content-Encoding")); enc {
	case "", "identity":
	case "gzip":
		zr, err := gzip.NewReader(resp.Body)
		if err == io.EOF {
			return nil, nil // an empty gzip body
		}
		if err != nil {
			return nil, fmt.Errorf("gzip: %w", err)
		}
		defer zr.Close()
		body = zr
	default:
		return nil, fmt.Errorf("unsupported Content-Encoding %q", enc)
	}
	b, err := io.ReadAll(io.LimitReader(body, MaxBody+1))
	if err != nil {
		return nil, fmt.Errorf("reading body: %w", err)
	}
	if len(b) > MaxBody {
		return nil, ErrTooLarge
	}
	return b, nil
}

// postTypes are the only content types a POST may carry: OSV's querybatch and the push text.
var postTypes = map[string]bool{"application/json": true, "text/plain; charset=utf-8": true}

// Post sends body to rawURL with the same guards as Get (https only, no IP literal, no private
// address after resolution, the decompressed cap, the time limits). It sends only the User-Agent,
// the Content-Type and Accept-Encoding, and NEVER follows a redirect: a redirected POST would carry
// its body (the package list, the push text) to another address, so a 3xx comes back as the
// response and the caller treats it as a failure. Its errors never contain the URL or its host
// (the push address is a secret, spec §7.5).
func (c *Client) Post(ctx context.Context, rawURL, contentType string, body []byte) (*Response, error) {
	if !postTypes[contentType] {
		return nil, ErrContentType
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, errAddress // url.Parse's own error quotes the address
	}
	if u.Scheme != "https" {
		return nil, ErrNotHTTPS
	}
	if net.ParseIP(u.Hostname()) != nil {
		return nil, ErrBlockedAddress
	}
	ctx, cancel := context.WithTimeout(ctx, downloadLimit)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(body))
	if err != nil {
		return nil, urlFree(err, u.Hostname())
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Accept-Encoding", "gzip")
	hc := *c.hc
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Do(req)
	if err != nil {
		return nil, urlFree(err, u.Hostname())
	}
	defer resp.Body.Close()
	res := &Response{Status: resp.StatusCode, Proto: resp.Proto, Header: resp.Header} // no FinalURL: it would hold the address
	b, err := readBody(resp)
	if err != nil {
		return res, urlFree(err, u.Hostname())
	}
	res.Body = b
	return res, nil
}

var errAddress = errors.New("refused: the address does not parse")

// urlFree removes the URL from an error: a *url.Error prints the whole URL, so it becomes its
// operation and cause; and the host, which a DNS or TLS error names, is replaced in the text. The
// cause stays reachable with errors.Is and errors.As.
func urlFree(err error, host string) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = fmt.Errorf("%s: %w", ue.Op, ue.Err)
	}
	msg := err.Error()
	if host != "" && strings.Contains(strings.ToLower(msg), strings.ToLower(host)) {
		msg = replaceFold(msg, host, "the server")
	}
	// A dial error carries the resolved address ("dial tcp 203.0.113.5:443"): the push server's
	// IP, always replaced (3b minor m11).
	msg = ipv6Address.ReplaceAllString(ipv4Address.ReplaceAllString(msg, "the server"), "the server")
	if msg == err.Error() {
		return err
	}
	return scrubbed{msg: msg, err: err}
}

var (
	ipv4Address = regexp.MustCompile(`(\d{1,3}\.){3}\d{1,3}(:\d+)?`)
	ipv6Address = regexp.MustCompile(`\[[0-9A-Fa-f:.]+\](:\d+)?`)
)

type scrubbed struct {
	msg string
	err error
}

func (s scrubbed) Error() string { return s.msg }
func (s scrubbed) Unwrap() error { return s.err }

// replaceFold replaces every occurrence of old in s, ignoring ASCII case (host names are ASCII).
func replaceFold(s, old, new string) string {
	var b strings.Builder
	ls, lo := strings.ToLower(s), strings.ToLower(old)
	for {
		i := strings.Index(ls, lo)
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		b.WriteString(s[:i])
		b.WriteString(new)
		s, ls = s[i+len(old):], ls[i+len(old):]
	}
}

func hostAllowed(host, orig string, extra []string) bool {
	if strings.EqualFold(host, orig) {
		return true
	}
	for _, h := range extra {
		if strings.EqualFold(host, h) {
			return true
		}
	}
	return false
}
