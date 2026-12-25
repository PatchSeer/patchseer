package sources

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/patchseer/patchseer/internal/fetch"
)

// dohEndpoint is asked by IP literal, so the diagnosis never depends on the DNS it diagnoses
// (Question 30): the one exception to the fetch client's IP-literal rule, written here and
// nowhere else.
const dohEndpoint = "https://1.1.1.1/dns-query"

const (
	typeA    = 1
	typeAAAA = 28
	maxDoH   = 64 << 10
)

// dohClient is used only by Resolve1111: it never follows a redirect.
var dohClient = func() *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.ForceAttemptHTTP2 = true
	return &http.Client{Timeout: 10 * time.Second, Transport: t,
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("dns-over-https: redirect refused") }}
}()

// Resolve1111 asks 1.1.1.1 over DNS-over-HTTPS (RFC 8484), ONLY to name a DNS-filtered failure
// (spec §2.3 item 3, §5.5). Plain DNS to 1.1.1.1 is intercepted by some VPNs, so a filtered name
// looked dead; an HTTPS request to 1.1.1.1 gets through. The only thing sent is the failing
// source's host name; the scanner never connects to the address returned. An A record is asked
// first, AAAA only when there was no A answer.
func Resolve1111(ctx context.Context, host string) ([]net.IP, error) {
	ips, err := resolveDoH(ctx, dohClient, dohEndpoint, host, typeA)
	if err != nil || len(ips) > 0 {
		return ips, err
	}
	return resolveDoH(ctx, dohClient, dohEndpoint, host, typeAAAA)
}

var dnsName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$`)

// resolveDoH sends one GET with the query in its "dns" parameter, Accept: application/dns-message
// and the honest User-Agent. A host that is not a DNS name is refused before any request.
func resolveDoH(ctx context.Context, hc *http.Client, endpoint, host string, qtype uint16) ([]net.IP, error) {
	if len(host) > 253 || !dnsName.MatchString(host) {
		return nil, errors.New("dns-over-https: not a DNS name")
	}
	u := endpoint + "?dns=" + base64.RawURLEncoding.EncodeToString(dnsQuery(host, qtype))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", fetch.UserAgent)
	req.Header.Set("Accept", "application/dns-message")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("dns-over-https: HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxDoH+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxDoH {
		return nil, errors.New("dns-over-https: answer over 64 KB")
	}
	ips, err := dnsAnswers(b, qtype)
	var de *net.DNSError
	if errors.As(err, &de) {
		de.Name = host
	}
	return ips, err
}

// dnsQuery is a DNS query message: ID 0 (RFC 8484 asks for 0, so answers cache), recursion
// desired, one question of class IN.
func dnsQuery(host string, qtype uint16) []byte {
	m := []byte{0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		m = append(m, byte(len(label)))
		m = append(m, label...)
	}
	m = append(m, 0)
	m = binary.BigEndian.AppendUint16(m, qtype)
	return binary.BigEndian.AppendUint16(m, 1)
}

var errDNSTruncated = errors.New("dns: truncated message")

// dnsAnswers reads a DNS response: it must be a response (QR) to ID 0; RCODE 3 is an answer, "no
// such host"; any other non-zero RCODE an error. It skips the questions and returns the answers of
// qtype (A: 4 bytes, AAAA: 16), skipping others (a CNAME). Names are walked through their
// compression pointers, at most 16 jumps and never past the message.
func dnsAnswers(msg []byte, qtype uint16) ([]net.IP, error) {
	if len(msg) < 12 {
		return nil, errDNSTruncated
	}
	if binary.BigEndian.Uint16(msg[0:2]) != 0 || msg[2]&0x80 == 0 {
		return nil, errors.New("dns: not a response to this query")
	}
	switch rcode := msg[3] & 0x0F; rcode {
	case 0:
	case 3:
		return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
	default:
		return nil, fmt.Errorf("dns: answer code %d", rcode)
	}
	qd, an := int(binary.BigEndian.Uint16(msg[4:6])), int(binary.BigEndian.Uint16(msg[6:8]))
	off := 12
	var err error
	for i := 0; i < qd; i++ {
		if off, err = skipName(msg, off); err != nil {
			return nil, err
		}
		off += 4 // type and class
	}
	var ips []net.IP
	for i := 0; i < an; i++ {
		if off, err = skipName(msg, off); err != nil {
			return nil, err
		}
		if off+10 > len(msg) {
			return nil, errDNSTruncated
		}
		typ := binary.BigEndian.Uint16(msg[off : off+2])
		n := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+n > len(msg) {
			return nil, errDNSTruncated
		}
		if typ == qtype && ((qtype == typeA && n == 4) || (qtype == typeAAAA && n == 16)) {
			ips = append(ips, net.IP(append([]byte(nil), msg[off:off+n]...)))
		}
		off += n
	}
	return ips, nil
}

// skipName returns the offset after the name at off, following compression pointers to check
// that the name ends: at most 16 jumps, never past the message.
func skipName(msg []byte, off int) (int, error) {
	next, jumps := -1, 0
	for {
		if off >= len(msg) {
			return 0, errDNSTruncated
		}
		l := int(msg[off])
		switch {
		case l == 0:
			if next < 0 {
				next = off + 1
			}
			return next, nil
		case l&0xC0 == 0xC0:
			if off+1 >= len(msg) {
				return 0, errDNSTruncated
			}
			if next < 0 {
				next = off + 2
			}
			if jumps++; jumps > 16 {
				return 0, errors.New("dns: too many compression pointers")
			}
			off = (l&0x3F)<<8 | int(msg[off+1])
		case l&0xC0 != 0:
			return 0, errors.New("dns: bad label")
		default:
			off += 1 + l
		}
	}
}
