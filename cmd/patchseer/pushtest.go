package main

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/patchseer/patchseer/internal/delivery"
	"github.com/patchseer/patchseer/internal/fetch"
	"github.com/patchseer/patchseer/internal/legacy"
)

// cmdPushTest sends one test push to the push variable, so the channel can be checked before
// the first real urgent item. It prints "push sent" or a fixed error, never the address.
func cmdPushTest(stdout, stderr io.Writer, getenv func(string) string, post func(context.Context, string, string, []byte) (*fetch.Response, error)) int {
	addr, state := delivery.PushAddress(getenv)
	// The old name is taken from internal/legacy, never written out here (the old-name guard).
	if delivery.PushUsesLegacy(getenv) {
		fmt.Fprintln(stderr, "using the old variable "+legacy.PushVariable+": rename it to "+delivery.PushVariable)
	} else if strings.TrimSpace(getenv(legacy.PushVariable)) != "" {
		fmt.Fprintln(stderr, "ignoring the old variable "+legacy.PushVariable+": "+delivery.PushVariable+" is set; remove the old one")
	}
	switch state {
	case "off":
		fmt.Fprintln(stderr, "push off: set "+delivery.PushVariable)
		return 3
	case "invalid":
		fmt.Fprintln(stderr, "push invalid: "+delivery.PushVariable+" is not a valid https address")
		return 3
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := delivery.Push(ctx, post, addr, delivery.TestPushText); err != nil {
		fmt.Fprintln(stderr, err)
		return 3
	}
	fmt.Fprintln(stdout, "push sent")
	return 0
}
