package delivery

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/patchseer/patchseer/internal/fetch"
	"github.com/patchseer/patchseer/internal/legacy"
)

// PushVariable names the push address (Question 16): the scanner's own variable, set by the user
// to their notification topic. The address is a secret: no error, note, status field, log or
// console line ever holds it (spec §7.5).
const PushVariable = "PATCHSEER_PUSH_URL"

// TestPushText is what `patchseer push-test` sends.
const TestPushText = "Security scanner: test push. Nothing is wrong."

// PushAddress reads the address: "off" when unset, "invalid" when it is not an https address with
// a host (no user part, no IP literal, no space in the path), else "on". PushVariable is read; the
// old variable only while PushVariable is empty (sharing design §3.8).
func PushAddress(getenv func(string) string) (addr, state string) {
	v := strings.TrimSpace(getenv(PushVariable))
	if v == "" {
		v = strings.TrimSpace(getenv(legacy.PushVariable))
	}
	if v == "" {
		return "", "off"
	}
	u, err := url.Parse(v)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" || net.ParseIP(u.Hostname()) != nil ||
		strings.Contains(u.Path, " ") {
		return "", "invalid"
	}
	return v, "on"
}

// PushUsesLegacy reports that the address in use comes from the old variable: the new one is
// empty and the old one is not. push-test then tells the user to rename it.
func PushUsesLegacy(getenv func(string) string) bool {
	return strings.TrimSpace(getenv(PushVariable)) == "" && strings.TrimSpace(getenv(legacy.PushVariable)) != ""
}

// PushText is the generic push text: a count only, never what was found (spec §7.5).
func PushText(n int) string {
	if n == 1 {
		return "Security scanner: 1 new urgent item. Open URGENT.md in your security-digest folder."
	}
	return fmt.Sprintf("Security scanner: %d new urgent items. Open URGENT.md in your security-digest folder.", n)
}

// Push sends text to addr as text/plain. A 2xx is success; otherwise the error is "push failed:
// HTTP <code>" or "push failed: " and the cause, with the address and its host removed even when
// the post function's own error held them (fetch.Post already removes them; this is the second
// guard).
func Push(ctx context.Context, post func(ctx context.Context, url, ct string, body []byte) (*fetch.Response, error), addr, text string) error {
	res, err := post(ctx, addr, "text/plain; charset=utf-8", []byte(text))
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		msg := err.Error()
		if u, perr := url.Parse(addr); perr == nil && u.Hostname() != "" {
			msg = strings.ReplaceAll(msg, addr, "the push address")
			msg = strings.ReplaceAll(strings.ReplaceAll(msg, u.Host, "the push server"), u.Hostname(), "the push server")
		}
		return errors.New("push failed: " + msg)
	}
	if res.Status < 200 || res.Status > 299 {
		return fmt.Errorf("push failed: HTTP %d", res.Status)
	}
	return nil
}
