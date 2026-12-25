// Package netgate waits for the network before a run fetches anything (spec §3.2a): a PC just
// woken from sleep, or while a VPN or Wi-Fi is still connecting, must end "offline", not with every
// source counted as failed.
package netgate

import (
	"context"
	"time"
)

// Wait probes until the probe succeeds or max has passed, sleeping every between probes. It
// returns whether the network came up and how long it waited.
func Wait(ctx context.Context, probe func(context.Context) error, max, every time.Duration, sleep func(time.Duration)) (bool, time.Duration) {
	var waited time.Duration
	for {
		pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err := probe(pctx)
		cancel()
		if err == nil {
			return true, waited
		}
		if waited >= max || ctx.Err() != nil {
			return false, waited
		}
		sleep(every)
		waited += every
	}
}
