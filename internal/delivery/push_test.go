package delivery

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/patchseer/patchseer/internal/fetch"
)

func TestPushAddress(t *testing.T) {
	cases := map[string]string{
		"": "off", "https://ntfy.example/topic-x": "on", "http://ntfy.example/t": "invalid",
		"https://user:pw@ntfy.example/t": "invalid", "https://192.0.2.1/t": "invalid", "https:///t": "invalid", "not a url": "invalid",
	}
	for v, want := range cases {
		if _, got := PushAddress(func(string) string { return v }); got != want {
			t.Errorf("%q: %s, want %s", v, got, want)
		}
	}
}

func TestPushTextWording(t *testing.T) { // not TestPushText: that name is the test push's constant
	if PushText(1) != "Security scanner: 1 new urgent item. Open URGENT.md in your security-digest folder." ||
		PushText(3) != "Security scanner: 3 new urgent items. Open URGENT.md in your security-digest folder." {
		t.Fatal(PushText(1), PushText(3))
	}
}

func TestPushSendsOnlyTheGenericTextAndNeverNamesTheAddress(t *testing.T) {
	addr := "https://ntfy.example/secret-topic-123"
	var sent []byte
	ok := func(_ context.Context, url, ct string, b []byte) (*fetch.Response, error) {
		if url != addr || ct != "text/plain; charset=utf-8" {
			return nil, errors.New("wrong request")
		}
		sent = b
		return &fetch.Response{Status: 200}, nil
	}
	if err := Push(context.Background(), ok, addr, PushText(1)); err != nil || string(sent) != PushText(1) {
		t.Fatalf("err %v sent %q", err, sent)
	}
	for _, post := range []func(context.Context, string, string, []byte) (*fetch.Response, error){
		func(context.Context, string, string, []byte) (*fetch.Response, error) { return &fetch.Response{Status: 500}, nil },
		func(context.Context, string, string, []byte) (*fetch.Response, error) { return nil, errors.New("dial tcp: connection refused") },
		// Build ruling: even a raw *url.Error (a post that is not fetch.Post) never reaches the text.
		func(context.Context, string, string, []byte) (*fetch.Response, error) {
			return nil, &url.Error{Op: "Post", URL: addr, Err: errors.New("lookup ntfy.example: no such host")}
		},
	} {
		err := Push(context.Background(), post, addr, PushText(1))
		if err == nil || strings.Contains(err.Error(), "secret-topic-123") || strings.Contains(err.Error(), "ntfy.example") {
			t.Fatalf("err %v", err)
		}
	}
}
