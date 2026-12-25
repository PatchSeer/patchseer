package sources

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/patchseer/patchseer/internal/fetch"
)

var exampleQuery = []byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
	7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}

func TestDNSQueryWireFormat(t *testing.T) {
	if got := dnsQuery("example.com", 1); !bytes.Equal(got, exampleQuery) {
		t.Fatalf("% x", got)
	}
}

// answer builds a response to exampleQuery: rcode, then answers given as (type, rdata), each named by a
// compression pointer to the question's name (offset 12).
func answer(rcode byte, rrs ...[2][]byte) []byte {
	m := append([]byte{}, exampleQuery...)
	m[2], m[3] = 0x81, 0x80|rcode
	m[7] = byte(len(rrs))
	for _, rr := range rrs {
		m = append(m, 0xC0, 12, 0, rr[0][0], 0, 1, 0, 0, 0, 60, 0, byte(len(rr[1])))
		m = append(m, rr[1]...)
	}
	return m
}

func TestDNSAnswersParsesAAndSkipsCNAME(t *testing.T) {
	msg := answer(0, [2][]byte{{5}, {3, 'w', 'w', 'w', 0xC0, 12}}, [2][]byte{{1}, {93, 184, 216, 34}})
	ips, err := dnsAnswers(msg, 1)
	if err != nil || len(ips) != 1 || !ips[0].Equal(net.IPv4(93, 184, 216, 34)) {
		t.Fatalf("ips %v err %v", ips, err)
	}
}

func TestDNSAnswersNXDOMAINIsNotFound(t *testing.T) {
	_, err := dnsAnswers(answer(3), 1)
	var de *net.DNSError
	if !errors.As(err, &de) || !de.IsNotFound {
		t.Fatalf("err %v: an NXDOMAIN is an answer (the name does not exist), not a failure to ask", err)
	}
}

func TestDNSAnswersRefusesBrokenMessages(t *testing.T) {
	full := answer(0, [2][]byte{{1}, {93, 184, 216, 34}})
	loop := answer(0, [2][]byte{{1}, {1, 2, 3, 4}})
	loop[len(exampleQuery)], loop[len(exampleQuery)+1] = 0xC0, byte(len(exampleQuery)) // a pointer to itself
	for name, msg := range map[string][]byte{"truncated": full[:len(full)-2], "pointer loop": loop, "empty": nil} {
		if _, err := dnsAnswers(msg, 1); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestResolveDoHAsksOnlyTheHostName(t *testing.T) {
	var hits int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		q := r.URL.Query()
		raw, err := base64.RawURLEncoding.DecodeString(q.Get("dns"))
		if len(q) != 1 || err != nil || !bytes.Equal(raw, exampleQuery) {
			t.Errorf("query %v", r.URL.RawQuery)
		}
		for k := range r.Header {
			switch k {
			case "User-Agent", "Accept", "Accept-Encoding":
			default:
				t.Errorf("unexpected header %s", k)
			}
		}
		if r.Header.Get("User-Agent") != fetch.UserAgent || r.Header.Get("Accept") != "application/dns-message" {
			t.Errorf("headers %v", r.Header)
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(answer(0, [2][]byte{{1}, {93, 184, 216, 34}}))
	}))
	defer srv.Close()
	ips, err := resolveDoH(context.Background(), srv.Client(), srv.URL+"/dns-query", "example.com", 1)
	if err != nil || len(ips) != 1 || hits != 1 {
		t.Fatalf("ips %v err %v hits %d", ips, err, hits)
	}
	if _, err := resolveDoH(context.Background(), srv.Client(), srv.URL+"/dns-query", "bad host/x?y", 1); err == nil || hits != 1 {
		t.Fatalf("a malformed host name must be refused before any request: err %v hits %d", err, hits)
	}
}

func TestResolve1111UsesTheFixedEndpoint(t *testing.T) {
	if dohEndpoint != "https://1.1.1.1/dns-query" {
		t.Fatalf("endpoint %q: the diagnosis must not depend on the DNS it diagnoses", dohEndpoint)
	}
}
