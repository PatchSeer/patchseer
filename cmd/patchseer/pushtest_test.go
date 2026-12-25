package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/patchseer/patchseer/internal/delivery"
	"github.com/patchseer/patchseer/internal/fetch"
	"github.com/patchseer/patchseer/internal/legacy"
)

func TestPushTestCommand(t *testing.T) {
	const addr = "https://ntfy.example/secret-topic-123"
	getenv := func(k string) string {
		if k == delivery.PushVariable {
			return addr
		}
		return ""
	}
	post := func(status int) func(context.Context, string, string, []byte) (*fetch.Response, error) {
		return func(_ context.Context, url, _ string, b []byte) (*fetch.Response, error) {
			if url != addr || string(b) != delivery.TestPushText {
				t.Errorf("sent %q to the wrong place", b)
			}
			return &fetch.Response{Status: status}, nil
		}
	}
	for _, c := range []struct {
		status int
		code   int
		want   string
	}{{200, 0, "push sent"}, {500, 3, "push failed: HTTP 500"}} {
		var out, errOut bytes.Buffer
		if got := cmdPushTest(&out, &errOut, getenv, post(c.status)); got != c.code || !strings.Contains(out.String()+errOut.String(), c.want) {
			t.Errorf("status %d: exit %d, output %q %q", c.status, got, out.String(), errOut.String())
		}
		if strings.Contains(out.String()+errOut.String(), "ntfy.example") {
			t.Fatal("push-test printed the address")
		}
	}
	var out, errOut bytes.Buffer
	if got := cmdPushTest(&out, &errOut, func(string) string { return "" }, post(200)); got != 3 ||
		!strings.Contains(out.String()+errOut.String(), "push off: set PATCHSEER_PUSH_URL") {
		t.Fatalf("unset: exit %d %q %q", got, out.String(), errOut.String())
	}
}

// Sharing design §3.8 and the plan's Review Focus 4: the old variable is still read while the new
// one is empty, and push-test says to rename it; with both set, the new one wins and push-test says
// the old one is ignored. Neither notice prints an address.
func TestPushTestNamesTheOldVariable(t *testing.T) {
	const newAddr, oldAddr = "https://ntfy.example/new-topic", "https://ntfy.example/old-topic"
	for _, c := range []struct {
		name     string
		env      map[string]string
		sentTo   string
		notice   string
		noNotice string
	}{
		{"old only", map[string]string{legacy.PushVariable: oldAddr}, oldAddr,
			"using the old variable " + legacy.PushVariable + ": rename it to PATCHSEER_PUSH_URL", "ignoring"},
		{"both", map[string]string{legacy.PushVariable: oldAddr, "PATCHSEER_PUSH_URL": newAddr}, newAddr,
			"ignoring the old variable " + legacy.PushVariable, "using the old variable"},
		{"new only", map[string]string{"PATCHSEER_PUSH_URL": newAddr}, newAddr, "", "old variable"},
	} {
		var sent string
		post := func(_ context.Context, url, _ string, _ []byte) (*fetch.Response, error) {
			sent = url
			return &fetch.Response{Status: 200}, nil
		}
		var out, errOut bytes.Buffer
		code := cmdPushTest(&out, &errOut, func(k string) string { return c.env[k] }, post)
		all := out.String() + errOut.String()
		if code != 0 || sent != c.sentTo {
			t.Errorf("%s: exit %d, sent to %q, want %q", c.name, code, sent, c.sentTo)
		}
		if c.notice != "" && !strings.Contains(all, c.notice) {
			t.Errorf("%s: output %q lacks %q", c.name, all, c.notice)
		}
		if strings.Contains(all, c.noNotice) || strings.Contains(all, "ntfy.example") {
			t.Errorf("%s: output %q holds %q or an address", c.name, all, c.noNotice)
		}
	}
}
