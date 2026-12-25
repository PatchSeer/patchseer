package runner

import (
	"context"
	"errors"
	"time"

	"github.com/patchseer/patchseer/internal/fetch"
)

// probeURLs are the network check (spec §3.2a, amended 2026-10-20 to any of three hosts): small
// files on three providers, so one blocked host does not make every run "offline". Probed
// 2026-10-20: each answered 200 (about 400 B, 2.2 KB and 219 B).
var probeURLs = []string{
	"https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/delta.json",
	"https://www.cisa.gov/robots.txt",
	"https://msrc.microsoft.com/robots.txt",
}

// networkProbe is the network gate's probe: up when any check host answers.
func networkProbe(get func(context.Context, fetch.Request) (*fetch.Response, error)) func(context.Context) error {
	return func(ctx context.Context) error { return probeAny(ctx, get, probeURLs) }
}

// probeAny asks each URL in order and returns nil at the first 2xx answer. When ctx has a
// deadline, each host gets an equal share of the time left, so a host that never answers (packets
// dropped) cannot use up the time of the hosts after it. The error is fixed text: it is never shown.
func probeAny(ctx context.Context, get func(context.Context, fetch.Request) (*fetch.Response, error), urls []string) error {
	for i, u := range urls {
		hctx, cancel := ctx, context.CancelFunc(func() {})
		if dl, ok := ctx.Deadline(); ok {
			hctx, cancel = context.WithTimeout(ctx, time.Until(dl)/time.Duration(len(urls)-i))
		}
		res, err := get(hctx, fetch.Request{URL: u})
		cancel()
		if err == nil && res.Status >= 200 && res.Status < 300 {
			return nil
		}
	}
	return errors.New("no network check host answered")
}
