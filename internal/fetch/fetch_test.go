package fetch

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

func TestURLFreeScrubsDialAddresses(t *testing.T) { // 3b minor m11
	for _, msg := range []string{
		"dial tcp 203.0.113.5:443: connectex: No connection could be made",
		"dial tcp [2001:db8::1]:443: connectex: No connection could be made",
	} {
		err := urlFree(&url.Error{Op: "Post", URL: "https://ntfy.example/secret-topic", Err: errors.New(msg)}, "ntfy.example")
		s := err.Error()
		for _, secret := range []string{"203.0.113.5", "2001:db8", "ntfy.example", "secret-topic"} {
			if strings.Contains(s, secret) {
				t.Fatalf("%q shows %q", s, secret)
			}
		}
		if !strings.Contains(s, "connectex") || !strings.Contains(s, "the server") {
			t.Fatalf("the cause is kept: %q", s)
		}
	}
}

// testClient talks to srv for EVERY host name (its certificate is valid for example.com), through
// the same address guard as production, with loopback allowed only here.
func testClient(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	c := &Client{allowLoopback: true}
	pool := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	tr := c.transport(&tls.Config{RootCAs: pool, ServerName: "example.com"})
	addr := srv.Listener.Addr().String()
	d := &net.Dialer{Timeout: headerTimeout, Control: c.guard}
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return d.DialContext(ctx, network, addr)
	}
	c.hc = &http.Client{Transport: tr}
	return c
}

func gz(b []byte) []byte {
	var buf bytes.Buffer
	w, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	w.Write(b)
	w.Close()
	return buf.Bytes()
}

func TestHonestUserAgentGzipAndHTTP2(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		// The literal, not the constant: a test comparing against UserAgent would follow any change to it.
		if r.Header.Get("User-Agent") != "PatchSeer/0.2 (personal feed reader; +https://github.com/patchseer)" || r.Header.Get("Accept-Encoding") != "gzip" {
			http.Error(w, "bad headers", 400)
			return
		}
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("ETag", `"v1"`)
		w.Write(gz([]byte("hello")))
	})
	res, err := c.Get(context.Background(), Request{URL: "https://example.com/feed"})
	if err != nil || res.Status != 200 || string(res.Body) != "hello" || res.Proto != "HTTP/2.0" || res.ETag != `"v1"` {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}

func TestCapCountsDecompressedBytes(t *testing.T) {
	bomb := gz(make([]byte, MaxBody+1024)) // about 65 KB on the wire
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		w.Write(bomb)
	})
	if _, err := c.Get(context.Background(), Request{URL: "https://example.com/bomb"}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
}

func TestRedirectRules(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/to-http":
			http.Redirect(w, r, "http://example.com/x", http.StatusFound)
		case "/to-other":
			http.Redirect(w, r, "https://other.example.com/final", http.StatusFound)
		case "/moved":
			http.Redirect(w, r, "/final", http.StatusMovedPermanently)
		case "/final":
			w.Write([]byte("ok"))
		}
	})
	ctx := context.Background()
	if _, err := c.Get(ctx, Request{URL: "https://example.com/to-http"}); !errors.Is(err, ErrNotHTTPS) {
		t.Fatalf("redirect to http: err = %v", err)
	}
	if _, err := c.Get(ctx, Request{URL: "https://example.com/to-other"}); !errors.Is(err, ErrRedirectHost) {
		t.Fatalf("redirect to an unlisted host: err = %v", err)
	}
	res, err := c.Get(ctx, Request{URL: "https://example.com/to-other", RedirectHosts: []string{"other.example.com"}})
	if err != nil || string(res.Body) != "ok" || !strings.HasPrefix(res.FinalURL, "https://other.example.com/") {
		t.Fatalf("listed redirect host: res=%+v err=%v", res, err)
	}
	res, err = c.Get(ctx, Request{URL: "https://example.com/moved"})
	if err != nil || !strings.HasSuffix(res.MovedTo, "/final") {
		t.Fatalf("permanent move not recorded: res=%+v err=%v", res, err)
	}
}

func TestValidatorsEchoedByteForByte(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == `W/"abc-gzip"` && r.Header.Get("If-Modified-Since") == "Thu, 15 Oct 2026 20:46:00 GMT" {
			w.Header().Set("Content-Encoding", "gzip") // a 304 with this header must not trip the gzip reader
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Write([]byte("full"))
	})
	res, err := c.Get(context.Background(), Request{URL: "https://example.com/f", ETag: `W/"abc-gzip"`, LastModified: "Thu, 15 Oct 2026 20:46:00 GMT"})
	if err != nil || res.Status != http.StatusNotModified || res.Body != nil {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}

func TestProductionClientRefusesNonHTTPSAndPrivateAddresses(t *testing.T) {
	c := New()
	ctx := context.Background()
	if _, err := c.Get(ctx, Request{URL: "http://example.com/"}); !errors.Is(err, ErrNotHTTPS) {
		t.Fatalf("http URL: err = %v", err)
	}
	if _, err := c.Get(ctx, Request{URL: "https://127.0.0.1/"}); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("IP literal: err = %v", err)
	}
	if _, err := c.Get(ctx, Request{URL: "https://localhost:9/"}); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("a name resolving to loopback: err = %v", err)
	}
	for _, ip := range []string{"10.1.2.3", "192.168.1.1", "169.254.1.1", "0.0.0.0", "100.101.102.103", "::1"} {
		if !IsBlocked(net.ParseIP(ip)) {
			t.Errorf("%s must be blocked", ip)
		}
	}
	if IsBlocked(net.ParseIP("1.1.1.1")) {
		t.Error("a public address must not be blocked")
	}
}

// Spec §5.4: defcon.org resets HTTP/1.1, so it proves HTTP/2 is negotiated. Network test: run with
// PATCHSEER_LIVE=1 (Task 19 runs it and must see it PASS, not skip).
func TestDefconNegotiatesHTTP2Live(t *testing.T) {
	if os.Getenv("PATCHSEER_LIVE") != "1" {
		t.Skip("live network test: set PATCHSEER_LIVE=1")
	}
	res, err := New().Get(context.Background(), Request{URL: "https://defcon.org/defconrss.xml"})
	if err != nil || res.Status != 200 || res.Proto != "HTTP/2.0" {
		t.Fatalf("res=%v err=%v", res, err)
	}
}

func TestPostSendsOnlyTheseHeaders(t *testing.T) {
	var got http.Header
	var body []byte
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		got, body = r.Header.Clone(), nil
		body, _ = io.ReadAll(r.Body)
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Write([]byte(`{"results":[]}`))
	})
	res, err := c.Post(context.Background(), "https://example.com/v1/querybatch", "application/json", []byte(`{"queries":[]}`))
	if err != nil || res.Status != 200 || string(res.Body) != `{"results":[]}` || string(body) != `{"queries":[]}` {
		t.Fatalf("res %+v err %v body %q", res, err, body)
	}
	for k := range got {
		switch k {
		case "User-Agent", "Content-Type", "Content-Length", "Accept-Encoding":
		default:
			t.Errorf("unexpected request header %s", k)
		}
	}
	if got.Get("User-Agent") != UserAgent || got.Get("Content-Type") != "application/json" {
		t.Fatalf("headers %v", got)
	}
}

func TestPostRefusesOtherContentTypes(t *testing.T) {
	var hits atomic.Int32
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) { hits.Add(1) })
	if _, err := c.Post(context.Background(), "https://example.com/x", "application/x-www-form-urlencoded", nil); !errors.Is(err, ErrContentType) || hits.Load() != 0 {
		t.Fatalf("err %v, %d requests made", err, hits.Load())
	}
}

// A redirected POST would carry its body (the package list, the push text) to another address.
func TestPostNeverFollowsARedirect(t *testing.T) {
	var second atomic.Int32
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/b" {
			second.Add(1)
			return
		}
		http.Redirect(w, r, "https://example.com/b", http.StatusTemporaryRedirect)
	})
	res, err := c.Post(context.Background(), "https://example.com/a", "text/plain; charset=utf-8", []byte("hi"))
	if err != nil || res.Status != http.StatusTemporaryRedirect || second.Load() != 0 {
		t.Fatalf("res %+v err %v, redirect target hit %d times", res, err, second.Load())
	}
}

func TestPostRefusesPlainHTTPAndIPLiterals(t *testing.T) {
	c := New()
	if _, err := c.Post(context.Background(), "http://example.com/x", "application/json", nil); !errors.Is(err, ErrNotHTTPS) {
		t.Fatalf("http: %v", err)
	}
	if _, err := c.Post(context.Background(), "https://192.0.2.1/x", "application/json", nil); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("IP literal: %v", err)
	}
}

// Spec §7.5: errors never reveal the push address (Go's url.Error prints the whole URL).
func TestPostErrorNeverNamesTheURL(t *testing.T) {
	c := New()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := c.Post(ctx, "https://push.invalid/secret-topic-123", "text/plain; charset=utf-8", []byte("x"))
	if err == nil || strings.Contains(err.Error(), "secret-topic-123") || strings.Contains(err.Error(), "push.invalid") {
		t.Fatalf("err %v", err)
	}
}

// A DNS failure names the host ("lookup <host>: no such host"): the push host is part of the
// address, so it never appears either. The dial is simulated: no network is used.
func TestPostErrorNeverNamesTheHost(t *testing.T) {
	c := &Client{}
	tr := c.transport(nil)
	tr.DialContext = func(context.Context, string, string) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Err: "no such host", Name: "Push.Invalid", IsNotFound: true}}
	}
	c.hc = &http.Client{Transport: tr}
	_, err := c.Post(context.Background(), "https://push.invalid/secret-topic-123", "text/plain; charset=utf-8", []byte("x"))
	var dnsErr *net.DNSError
	if err == nil || strings.Contains(strings.ToLower(err.Error()), "push.invalid") || strings.Contains(err.Error(), "secret-topic-123") || !errors.As(err, &dnsErr) {
		t.Fatalf("err %v (the cause must stay reachable with errors.As)", err)
	}
}

func TestPostCapCountsDecompressedBytes(t *testing.T) {
	bomb := gz(bytes.Repeat([]byte{0}, MaxBody+1))
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		w.Write(bomb)
	})
	if _, err := c.Post(context.Background(), "https://example.com/x", "application/json", []byte("{}")); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err %v", err)
	}
}
