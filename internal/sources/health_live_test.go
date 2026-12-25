package sources

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/fetch"
)

// Live, by hand only: proves dns_filtered is named through the real VPN path (review minor m2-e).
func TestDNSFilteredNamedThroughVPNLive(t *testing.T) {
	host := os.Getenv("PATCHSEER_BLOCKED_HOST")
	if os.Getenv("PATCHSEER_LIVE") != "1" || host == "" {
		t.Skip("live check: set PATCHSEER_LIVE=1 and PATCHSEER_BLOCKED_HOST")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	_, err := fetch.New().Get(ctx, fetch.Request{URL: "https://" + host + "/"})
	if err == nil {
		t.Fatalf("%s is not blocked on this computer, so this check proves nothing", host)
	}
	if st, _ := classifyFetchError(ctx, host, err, Resolve1111); st != DNSFiltered {
		t.Fatalf("state %s, want %s", st, DNSFiltered)
	}
}
