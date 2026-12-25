package runner

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/fetch"
)

var threeHosts = []string{"https://a.example/x", "https://b.example/robots.txt", "https://c.example/robots.txt"}

// scripted answers each URL with its own response; it honours a finished context as a real client
// does, and records what was asked.
type scripted struct {
	answers map[string]func(context.Context) (*fetch.Response, error)
	asked   []string
}

func (s *scripted) get(ctx context.Context, r fetch.Request) (*fetch.Response, error) {
	s.asked = append(s.asked, r.URL)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.answers[r.URL](ctx)
}

func refused(context.Context) (*fetch.Response, error) { return nil, errors.New("connection refused") }

func answer(code int) func(context.Context) (*fetch.Response, error) {
	return func(context.Context) (*fetch.Response, error) { return &fetch.Response{Status: code}, nil }
}

// Portability P24: one blocked host no longer makes every run "offline". A non-2xx answer (a
// filter's block page, a rate limit) does not count as up.
func TestProbeAnyUpWhenAnyHostAnswers(t *testing.T) {
	s := &scripted{answers: map[string]func(context.Context) (*fetch.Response, error){
		threeHosts[0]: refused, threeHosts[1]: answer(404), threeHosts[2]: answer(200)}}
	if err := probeAny(context.Background(), s.get, threeHosts); err != nil || !slices.Equal(s.asked, threeHosts) {
		t.Fatalf("err %v, asked %v", err, s.asked)
	}
}

func TestProbeAnyDownWhenNoneAnswers(t *testing.T) {
	s := &scripted{answers: map[string]func(context.Context) (*fetch.Response, error){
		threeHosts[0]: refused, threeHosts[1]: answer(503), threeHosts[2]: refused}}
	err := probeAny(context.Background(), s.get, threeHosts)
	if err == nil || err.Error() != "no network check host answered" || !slices.Equal(s.asked, threeHosts) {
		t.Fatalf("err %v, asked %v: all three hosts must be asked", err, s.asked)
	}
}

// A host that drops packets never answers before its time is up: it must not use up the time of
// the hosts after it (the gate gives each probe 30 seconds; the client's own connect limit is 20).
func TestProbeAnyGivesEachHostItsShare(t *testing.T) {
	silent := func(ctx context.Context) (*fetch.Response, error) { <-ctx.Done(); return nil, ctx.Err() }
	s := &scripted{answers: map[string]func(context.Context) (*fetch.Response, error){
		threeHosts[0]: silent, threeHosts[1]: silent, threeHosts[2]: answer(200)}}
	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancel()
	if err := probeAny(ctx, s.get, threeHosts); err != nil || len(s.asked) != 3 {
		t.Fatalf("err %v, asked %v: two silent hosts used up the third host's time", err, s.asked)
	}
}

// The real probe asks three hosts on three different providers, over https.
func TestNetworkProbeAsksThreeProviders(t *testing.T) {
	s := &scripted{answers: map[string]func(context.Context) (*fetch.Response, error){}}
	for _, u := range probeURLs {
		s.answers[u] = refused
	}
	if err := networkProbe(s.get)(context.Background()); err == nil {
		t.Fatal("no host answered: the probe must fail")
	}
	hosts := map[string]bool{}
	for _, raw := range s.asked {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" {
			t.Fatalf("probe URL %q is not https", raw)
		}
		hosts[u.Hostname()] = true
	}
	if len(s.asked) != 3 || len(hosts) != 3 {
		t.Fatalf("asked %v: want three different hosts", s.asked)
	}
}
